/**
 * Standalone VeriPro app, built inside the existing companion codebase.
 * Tabs: Jobs (board + accept), Post, Proof (one-tap drop-off photo + live status), Account (register + Xaman sign-in).
 * Shares device.ts (foreground camera + one foreground location fix), Xaman URL allowlist, hash-only evidence,
 * dollar-first amounts, theme, and kit controls. Zero custody: this app never holds funds, keys, or fulfillments.
 */
import { useCallback, useContext, useEffect, useMemo, useRef, useState, useSyncExternalStore, type ReactNode } from 'react';
import * as LocalAuthentication from 'expo-local-authentication';
import { AppState, Image, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { StatusBar } from 'expo-status-bar';
import { useFonts } from 'expo-font';
import { InstrumentSans_400Regular } from '@expo-google-fonts/instrument-sans/400Regular';
import { InstrumentSans_500Medium } from '@expo-google-fonts/instrument-sans/500Medium';
import { InstrumentSans_600SemiBold } from '@expo-google-fonts/instrument-sans/600SemiBold';
import { getRuntimeConfig } from '../config/runtimeConfig.ts';
import { bootGate, BOOT_COPY, type BootResult } from '../boot/bootGate.ts';
import { createApiClient, type ApiClient, type FetchLike } from '../api/client.ts';
import { ApiError } from '../api/client.ts';
import { setSha256Provider } from '../security/proofHash.ts';
import { expoSha256 } from '../security/expoSha256.ts';
import { buildLocationBlock, type EvidenceCommitment, type GpsFix } from '../security/proofHash.ts';
import { CONSENT_TEXT, hashFileThenDelete, hashLivePhotoThenDelete } from '../security/evidence.ts';
import { currentFix, fileIO, openUrl, pickFile, takePhoto } from '../platform/device.ts';
import { assertSafeXamanSignUrl } from '../auth/xaman.ts';
import { createXamanSession, isTerminalXamanOutcome, outcomeCopy, type Outcome, type PendingRequest, type RecoveredSignature } from '../auth/xamanSession.ts';
import { useXamanReturn } from '../auth/useXamanReturn.ts';
import { XamanSheet } from '../sheets/XamanSheet.tsx';
import { clearAllXamanRequests, clearXamanPending, deleteItem, loadItem, loadPendingWalletReverifications, loadPendingContactReverification, savePendingContactReverification, clearPendingContactReverification, migrateXamanPending, loadOtherXamanCheckLater, loadXamanCheckLater, onXamanCheckLaterReset, saveItem, saveXamanCheckLater } from '../storage/sessionStore.ts';
import { AmountReveal, AmountText } from '../ui/Amount.tsx';
import { toggleReveal } from '../ui/money.ts';
import { Body, Button, Check, Field, FOOTER_LINE, Note, Title, Workspace } from '../ui/kit.tsx';
import { Sidebar } from '../ui/Sidebar.tsx';
import { TestnetBanner } from '../ui/TestnetBanner.tsx';
import { LOGO_MARK_SOURCE as logo } from '../assets/logoMark.ts';
import { entryTheme, theme } from '../ui/theme.ts';
import { AppLockedContext, LockScreen } from '../screens/LockScreen.tsx';
import { createAppLock, renderLockGate } from '../auth/appLock.ts';
import { subscribeCredentialPrompt } from '../auth/credentialOperation.ts';
import { usePrivateScreen } from '../platform/privacyScreen.ts';
import { lockVault } from '../crypto/vault.ts';
import { deviceKey } from '../crypto/deviceKeyStore.ts';
import { createVeriProClient, type VeriProMember } from './client.ts';
import { sessions } from '../state/sessions.ts';
import { linkedAddress, nextStep } from '../auth/signInSteps.ts';
import { SignerProvider, useSigner, useXamanRecovered, recoveredLink, XamanStepUpContext } from '../flows/signer.tsx';
import { linkAccount } from '../flows/linkAccount.ts';
import { createHardwareSlot } from '../crypto/hardwareSlot.ts';
import { expoSecureSlotStore } from '../crypto/secureSlotStore.ts';
import { sha256Hex } from '../security/proofHash.ts';
import { AccountSignIn } from '../screens/AccountSignIn.tsx';
import {
  JOB_STATUS_LABEL, MEMBER_ROLES, PUBLIC_RECORD_SOURCES, RECORD_LABEL, ROLE_LABEL, SHIPPING_TIERS, SOURCE_WINGS,
  TIER_LABEL, TRADE_CATEGORIES, TRADE_LABEL, VERIPRO_COPY, WING_LABEL, areaLabel,
  buildJobBody, buildRegisterBody, canAcceptJobs, defaultTierForTrade, escrowStatusLine, gateCopy,
  type EscrowView, type MemberRole, type VeriProJob,
} from './model.ts';

setSha256Provider(expoSha256);
const config = getRuntimeConfig();
const hardware = createHardwareSlot(expoSecureSlotStore, sha256Hex);
const fetchImpl: FetchLike = (url, init) => fetch(url, init as RequestInit) as unknown as ReturnType<FetchLike>;

import { VeriProEarnings } from './VeriProEarnings.tsx';
import { ConfidentialityScreen, CONFIDENTIALITY_AGREEMENT } from './ConfidentialityScreen.tsx';
import { amountView } from '../ui/money.ts';
import { PayoutRange } from './PayoutRange.tsx';
type Tab = 'jobs' | 'post' | 'proof' | 'earnings' | 'account';
type Msg = { kind: 'ok' | 'warn' | 'err' | 'info'; text: string } | null;

function PrivateScreen({ name }: { name: string }) {
  usePrivateScreen(name);
  return null;
}

interface SavedSession { token: string; expiresAt: string; address?: string; memberId?: string; memberRole?: string; organizationName?: string }

function sayPro(e: unknown): string {
  const code = e && typeof e === 'object' && 'code' in e && typeof (e as { code: unknown }).code === 'string' ? (e as { code: string }).code : 'network';
  return gateCopy(code) ?? VERIPRO_COPY[code] ?? 'Something went wrong. Nothing was sent. Try again.';
}

function veriproXamanCopy(o: Outcome): string {
  if (o.state === 'error' && o.code && VERIPRO_COPY[o.code]) return VERIPRO_COPY[o.code]!;
  return outcomeCopy(o);
}

function VeriProLockup({ centered }: { centered?: boolean }) {
  return (
    <View style={[st.lockup, centered && st.lockupCentered]} accessible accessibilityRole="header" accessibilityLabel="VeriPro">
      <Image source={logo} style={st.lockupLogo} resizeMode="contain" />
      <View style={st.brandWrap}>
        <Text style={st.lockupName}>VeriPro</Text>
        <Text style={st.lockupSub}>Job Connector</Text>
      </View>
    </View>
  );
}

function Chips({ options, value, onChange, labelOf }: { options: readonly string[]; value: string; onChange: (v: string) => void; labelOf: (v: string) => string }) {
  const [viewport, setViewport] = useState(0);
  const [content, setContent] = useState(0);
  const [offset, setOffset] = useState(0);
  const [layouts, setLayouts] = useState<Record<string, { x: number; width: number }>>({});
  const overflow = viewport > 0 && content > viewport + 2;
  const max = Math.max(0, content - viewport);
  const progress = max > 0 ? Math.max(0, Math.min(1, offset / max)) : 0;
  const thumb = content > 0 ? Math.min(1, viewport / content) : 1;
  return (
    <View style={st.chipsBar}>
      <ScrollView
        horizontal
        style={st.chipsScroll}
        showsHorizontalScrollIndicator={false}
        contentContainerStyle={st.chips}
        keyboardShouldPersistTaps="handled"
        scrollEventThrottle={16}
        snapToOffsets={[...options.map((o) => layouts[o]?.x).filter((x): x is number => x !== undefined && x < max), max]}
        onLayout={(e) => setViewport(e.nativeEvent.layout.width)}
        onContentSizeChange={(w) => setContent(w)}
        onScroll={(e) => setOffset(e.nativeEvent.contentOffset.x)}
      >
        {options.map((o) => {
          const on = value === o;
          const l = layouts[o];
          const partial = overflow && l && l.width <= viewport && (l.x < offset - 1 || l.x + l.width > offset + viewport + 1);
          return (
            <Pressable
              key={o}
              onPress={() => onChange(o)}
              onLayout={(e) => {
                const { x, width } = e.nativeEvent.layout;
                setLayouts((prev) => prev[o]?.x === x && prev[o]?.width === width ? prev : { ...prev, [o]: { x, width } });
              }}
              accessibilityRole="button"
              accessibilityState={{ selected: on }}
              accessibilityLabel={labelOf(o)}
              style={({ pressed }) => [st.chip, on && st.chipOn, pressed && st.pressed, partial && st.chipPartial]}
            >
              <Text style={[st.chipText, on && st.chipTextOn]} numberOfLines={1}>{labelOf(o)}</Text>
            </Pressable>
          );
        })}
      </ScrollView>
      {overflow ? (
        <View testID="chips-scroll-indicator" accessibilityElementsHidden importantForAccessibility="no-hide-descendants" style={st.chipsTrack}>
          <View style={[st.chipsThumb, { width: Math.max(24, (viewport - 16) * thumb), marginLeft: progress * ((viewport - 16) - Math.max(24, (viewport - 16) * thumb)) }]} />
        </View>
      ) : null}
    </View>
  );
}

export function VeriProApp() {
  const [fontsLoaded] = useFonts({ InstrumentSans_400Regular, InstrumentSans_500Medium, InstrumentSans_600SemiBold });
  const [boot, setBoot] = useState<BootResult | null>(null);
  const [gate, setGate] = useState<'checking' | 'open' | 'closed'>('checking');
  const [gateText, setGateText] = useState('VeriPro is in development. The Testnet pilot is closed right now.');
  const [tab, setTab] = useState<Tab>('jobs');
  const [menuOpen, setMenuOpen] = useState(false);
  const [session, setSession] = useState<SavedSession | null>(null);
  const [proofJob, setProofJob] = useState<string | null>(null);
  const [proofSignIn, setProofSignIn] = useState(0);

  const api = useMemo(() => createVeriProClient({
    config, fetchImpl,
    getSessionToken: () => session?.token ?? null,
    getAccountToken: () => sessions.account()?.token ?? null,
    signDeviceProof: deviceKey.signProof,
  }), [session]);
  // Shared VeriChar account sign-in (passcode + 2-step) and step-up, as the vendor role: the proof route
  // checks a fresh vendor account session bound to the job's destination (the accepted pro's Xaman account).
  const accountApi = useMemo(() => createApiClient({
    config, fetchImpl,
    getPendingWalletReverifications: loadPendingWalletReverifications, pendingContactReverification: { save: savePendingContactReverification, load: loadPendingContactReverification, clear: clearPendingContactReverification }, getAccountGeneration: sessions.accountGeneration,
    getAccountToken: () => sessions.account()?.token ?? null,
    onAccountTokenRotated: (s) => { const cur = sessions.account(); return sessions.set('account', { ...(cur || {}), token: s.token, expiresAt: s.expiresAt || cur?.expiresAt || new Date(Date.now() + 30 * 60_000).toISOString() }); },
    getPortalToken: () => null,
    getRole: () => 'vendor',
    xamanClient: 'veripro-mobile',
  }), []);
  const [accountId, setAccountId] = useState<string | null>(null);
  const [bioOk, setBioOk] = useState(false);
  const [workspaceKey, setWorkspaceKey] = useState(0);
  const portalSession = useRef<SavedSession | null>(null);
  const livePortal = () => {
    const s = portalSession.current;
    return s && Date.parse(s.expiresAt) > Date.now() ? s : null;
  };
  const protectedSession = () => livePortal()?.token ?? sessions.account()?.token ?? null;
  const sessionIdentity = useRef('');
  const sessionGeneration = useRef(0);
  const currentSessionGeneration = () => {
    const s = livePortal();
    const identity = s ? 'portal:' + s.token : 'account:' + sessions.accountGeneration();
    if (identity !== sessionIdentity.current) {
      sessionIdentity.current = identity;
      sessionGeneration.current += 1;
    }
    return sessionGeneration.current;
  };
  const lockActions = useRef<{ verify: () => Promise<void>; expired: () => Promise<void>; signOut: () => Promise<void> } | null>(null);
  const [appLock] = useState(() => createAppLock({
    authenticate: (options) => LocalAuthentication.authenticateAsync(options),
    currentSession: protectedSession,
    currentSessionGeneration,
    verifySession: async () => { if (!lockActions.current) throw new Error('not_ready'); await lockActions.current.verify(); },
    onExpired: async () => { await lockActions.current?.expired(); },
    onSignOut: async () => { await lockActions.current?.signOut(); },
  }));
  const lockState = useSyncExternalStore(appLock.subscribe, appLock.getState, appLock.getState);
  const locked = lockState.phase === 'starting' || lockState.phase === 'locked';
  useEffect(() => {
    const sub = AppState.addEventListener('change', (state) => {
      // A proof sign-in can create only a VeriChar account session.
      if (state === 'background' && appLock.getState().phase === 'signedOut' && protectedSession()) appLock.signedIn();
      const away = appLock.appState(state);
      if (state === 'active' && away !== null && away > 60_000) {
        lockVault();
        if (protectedSession()) {
          setTab('jobs');
          setProofJob(null);
        }
      }
    });
    const unsubPrompt = subscribeCredentialPrompt(() => { appLock.settlePromptHold(); });
    return () => { sub.remove(); unsubPrompt(); };
  }, [appLock]);
  useEffect(() => { void hardware.available().then(setBioOk).catch(() => setBioOk(false)); }, []);

  const checkGate = async () => {
    setGate('checking');
    try {
      await api.status();
      setGate('open');
    } catch (e) {
      const code = e instanceof ApiError ? e.code : 'network';
      const closed = gateCopy(code);
      if (closed || (e instanceof ApiError && (e.status === 503 || e.status === 403))) {
        setGateText(closed ?? 'VeriPro is in development. The Testnet pilot is closed right now.');
        setGate('closed');
      } else {
        setGateText(sayPro(e));
        setGate('closed');
      }
    }
  };

  const runBoot = async () => {
    setBoot(null);
    const b = await bootGate(config, fetchImpl);
    setBoot(b);
    if (!b.ok) return;
    try {
      const raw = await loadItem('vc.portalSession');
      const s = raw ? (JSON.parse(raw) as SavedSession) : null;
      if (s && Date.parse(s.expiresAt) > Date.now() && /^vcs_[0-9a-f]{64}$/.test(s.token)) { portalSession.current = s; setSession(s); }
      else if (s) {
        await deleteItem('vc.portalSession');
      }
    } catch { portalSession.current = null; setSession(null); }
    await sessions.restore();
    appLock.restored();
    if (sessions.account()) {
      try {
        const sec = await accountApi.getSession();
        setAccountId(sec.account.id);
      } catch {
        // Keep account-bound Xaman requests until the same account signs in again.
      }
    }
    await checkGate();
  };
  useEffect(() => { void runBoot(); }, []);

  const veriProIdentity = useRef({ accountId, token: '' as string });
  useEffect(() => {
    if (!session) return;
    const checkExpiry = () => {
      if (Date.parse(session.expiresAt) <= Date.now()) {
        void saveSession(null).catch(() => undefined);
      }
    };
    const delay = Math.max(0, Date.parse(session.expiresAt) - Date.now());
    const timer = setTimeout(checkExpiry, Math.min(delay, 2_147_000_000));
    const sub = AppState.addEventListener('change', (state) => { if (state === 'active') checkExpiry(); });
    return () => { clearTimeout(timer); sub.remove(); };
    // saveSession only updates the portal session.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session]);

  const accountIdRef = useRef(accountId);
  accountIdRef.current = accountId;
  const loadVeriProIdentity = useCallback(async () => {
    const token = sessions.account()?.token;
    if (!token) return undefined;
    if (accountIdRef.current) return { accountId: accountIdRef.current, role: 'vendor' };
    if (veriProIdentity.current.token === token && veriProIdentity.current.accountId) {
      return { accountId: veriProIdentity.current.accountId, role: 'vendor' };
    }
    try {
      const sec = await accountApi.getSession();
      if (sessions.account()?.token !== token) return undefined;
      veriProIdentity.current = { accountId: sec.account.id, token };
      setAccountId(sec.account.id);
      return { accountId: sec.account.id, role: 'vendor' };
    } catch {
      return undefined;
    }
  }, [accountApi]);

  const saveSession = async (s: SavedSession | null) => {
    portalSession.current = s;
    setSession(s);
    if (s) {
      if (!appLock.isBlocked()) appLock.signedIn();
      await saveItem('vc.portalSession', JSON.stringify(s));
    } else {
      await deleteItem('vc.portalSession');
      if (!protectedSession()) appLock.cleared();
    }
  };

  const endLockedSession = async (expired: boolean) => {
    lockVault();
    await sessions.clear(expired ? { keepXaman: true } : undefined);
    await deleteItem(WALLET_PROOF_KEY);
    await deleteItem('vc.portalSession');
    portalSession.current = null;
    setSession(null);
    setAccountId(null);
    veriProIdentity.current = { accountId: null, token: '' };
    setProofJob(null);
    setTab('jobs');
    setWorkspaceKey((k) => k + 1);
    if (expired) appLock.cleared();
  };
  lockActions.current = {
    verify: async () => {
      const s = livePortal();
      if (s) {
        const client = createVeriProClient({ config, fetchImpl, getSessionToken: () => s.token });
        try {
          if (s.memberId) {
            const result = await client.getMember(s.memberId);
            if (!result?.member || result.member.id !== s.memberId) throw new ApiError(401, 'unauthorized');
          } else {
            await client.confidentiality();
          }
        } catch (e) {
          if (e instanceof ApiError && e.status === 404) throw new ApiError(401, 'unauthorized');
          throw e;
        }
      } else if (sessions.account()) {
        await accountApi.getSession();
      } else {
        throw new ApiError(401, 'unauthorized');
      }
    },
    expired: () => endLockedSession(true),
    signOut: async () => {
      const s = portalSession.current;
      const client = s ? createVeriProClient({ config, fetchImpl, getSessionToken: () => s.token }) : null;
      await Promise.allSettled([
        client ? client.logout() : null,
        sessions.account() ? accountApi.logout() : null,
      ]);
      await endLockedSession(false);
    },
  };

  if (!fontsLoaded || !boot || (boot.ok && gate === 'checking')) {
    return <Shell><Title>Starting…</Title><Body muted>Checking that VeriPro is on Testnet.</Body></Shell>;
  }
  if (!boot.ok) {
    return <Shell footer={<Button label="Try again" onPress={() => { void runBoot(); }} />}><Title>Not available right now</Title><Body>{BOOT_COPY[boot.reason]}</Body></Shell>;
  }
  if (gate === 'closed') {
    return (
      <Shell footer={<Button label="Try again" onPress={() => { void checkGate(); }} />}>
        <Title>VeriPro</Title>
        <Note kind="warn">{gateText}</Note>
        <Body muted>Nothing was sent. Jobs, sign-in, and proofs stay closed until the Testnet pilot is open.</Body>
      </Shell>
    );
  }

  const signedIn = !!session?.memberId;
  return (
    <AppLockedContext.Provider value={locked}>
    <SignerProvider api={accountApi} accountId={accountId} role="vendor" loadIdentity={loadVeriProIdentity} recoverSession={{ isAuthenticated: () => !!sessions.account(), onSignInRequired: () => { setProofSignIn((n) => n + 1); setTab('proof'); } }} hardware={bioOk ? hardware : null}>
    <View
      key={workspaceKey}
      style={st.root}
      pointerEvents={locked || appLock.isBlocked() ? 'none' : 'auto'}
      accessibilityElementsHidden={locked || appLock.isBlocked()}
      importantForAccessibility={locked || appLock.isBlocked() ? 'no-hide-descendants' : 'auto'}
    >
    {renderLockGate(appLock, 'veripro', () => (
    <SafeAreaView style={st.root} edges={['top', 'bottom', 'left', 'right']}>
      <StatusBar style="light" />
      <Workspace entry scroll={false} brandName="VeriPro" subtitle="Job Connector" onMenu={() => setMenuOpen(true)}
        footer={tab === 'account' && !signedIn ? <Body muted>{FOOTER_LINE}</Body> : undefined}>
      <VeriProLockup centered={tab === 'account' && !signedIn} />
      <View style={st.body}>
        {tab === 'jobs' ? <JobsTab key={session?.memberId ?? 'public'} api={api} session={session} onProof={(id) => { setProofJob(id); setTab('proof'); }} /> : null}
        {tab === 'post' ? <PostTab api={api} session={session} onNeedSignIn={() => setTab('account')} /> : null}
        {tab === 'proof' ? <ProofTab key={session?.memberId ?? 'public'} api={api} accountApi={accountApi} session={session} focusId={proofJob} onAccount={setAccountId} signInRequest={proofSignIn} /> : null}
        {tab === 'earnings' ? <VeriProEarnings api={api} signedIn={signedIn} onSignIn={() => setTab('account')} /> : null}
        <View style={tab === 'account' ? st.body : { display: 'none' }}>
          <AccountTab api={api} accountApi={accountApi} session={session} onSession={saveSession} active={tab === 'account'} onPayoutSaved={() => setTab('jobs')} />
        </View>
      </View>
      </Workspace>
      <Sidebar
        open={menuOpen && !locked}
        onClose={() => setMenuOpen(false)}
        signedIn={signedIn}
        contact={null}
        accountId={null}
        role="vendor"
        signingAddress={null}
        onSelectRole={() => undefined}
        onOpenWorkspace={() => undefined}
        onOpenSignIn={() => undefined}
        onOpenSettings={() => undefined}
        onOpenSigning={() => undefined}
        onOpenNeeds={() => undefined}
        onOpenEarnings={() => undefined}
        onOpenRecords={() => undefined}
        onOpenGifts={() => undefined}
        onSignOut={() => undefined}
        brandName="VeriPro"
        brandSubtitle="Job Connector"
        links={([
          ['jobs', 'Jobs'], ['post', 'Post'], ['proof', 'Proof'], ['earnings', 'Earnings'], ['account', signedIn ? 'Account' : 'Sign in'],
        ] as const).map(([id, label]) => ({ label, current: tab === id, onPress: () => setTab(id) }))}
      />
    </SafeAreaView>
    ))}
    </View>
    {locked || appLock.isBlocked() ? (
      <View style={st.lockCover} pointerEvents="auto" accessibilityViewIsModal>
        {lockState.phase === 'locked' ? <LockScreen lock={appLock} state={lockState} /> : null}
      </View>
    ) : null}
    </SignerProvider>
    </AppLockedContext.Provider>
  );
}

function Shell({ children, footer }: { children: ReactNode; footer?: ReactNode }) {
  return (
    <SafeAreaView style={st.root} edges={['top', 'bottom', 'left', 'right']}>
      <StatusBar style="light" />
      <Workspace entry brandName="VeriPro" subtitle="Job Connector">
      <ScrollView contentContainerStyle={st.center}>{children}</ScrollView>
      {footer ? <View style={st.footer}>{footer}</View> : null}
      </Workspace>
    </SafeAreaView>
  );
}

type Api = ReturnType<typeof createVeriProClient>;

function JobsTab({ api, session, onProof }: { api: Api; session: SavedSession | null; onProof: (id: string) => void }) {
  const [jobs, setJobs] = useState<VeriProJob[]>([]);
  const [trade, setTrade] = useState('');
  const [q, setQ] = useState('');
  const [openAmt, setOpenAmt] = useState<string | null>(null);
  const [msg, setMsg] = useState<Msg>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const accepting = useRef(false);
  const loadSequence = useRef(0);
  const mounted = useRef(true);
  const [agreementOpen, setAgreementOpen] = useState(false);
  const agreementResolve = useRef<((agreed: boolean) => void) | null>(null);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      agreementResolve.current?.(false);
      agreementResolve.current = null;
    };
  }, []);

  const [memberStatusMessage, setMemberStatusMessage] = useState('');
  const load = async (retained: Msg = null) => {
    const sequence = ++loadSequence.current;
    setMsg(retained);
    try {
      const query: Record<string, string> = { status: 'open' };
      if (trade) query.tradeCategory = trade;
      if (q.trim()) query.q = q.trim();
      const r = await api.listJobs(query);
      if (mounted.current && sequence === loadSequence.current) {
        setJobs(r.jobs.filter((j) => j.status === 'open'));
        setMemberStatusMessage(r.memberStatusMessage ?? '');
      }
    } catch (e) {
      if (mounted.current && sequence === loadSequence.current) setMsg(retained ?? { kind: 'err', text: sayPro(e) });
    }
  };
  useEffect(() => { void load(); }, [trade]);

  const askAgreement = () => new Promise<boolean>((resolve) => {
    agreementResolve.current = resolve;
    setAgreementOpen(true);
  });
  const finishAgreement = (agreed: boolean) => {
    const resolve = agreementResolve.current;
    agreementResolve.current = null;
    setAgreementOpen(false);
    resolve?.(agreed);
  };

  const accept = async (job: VeriProJob) => {
    if (!session) return setMsg({ kind: 'warn', text: 'Sign in with Xaman to accept a job.' });
    if (!canAcceptJobs(session.memberRole)) return setMsg({ kind: 'warn', text: VERIPRO_COPY.pro_role_required! });
    if (accepting.current) return;
    accepting.current = true;
    setBusy(job.needId); setMsg(null);
    try {
      try {
        await api.acceptJob(job.needId);
      } catch (e) {
        if (!(e instanceof ApiError) || e.code !== 'confidentiality_required') throw e;
        if (!mounted.current) return;
        const agreed = await askAgreement();
        if (!agreed || !mounted.current) {
          if (mounted.current) await load();
          return;
        }
        await api.acceptJob(job.needId);
      }
      if (!mounted.current) return;
      setMsg({ kind: 'ok', text: 'Accepted. Funds lock to you only after the payer funds this job. Nobody else holds them.' });
      await load();
      if (mounted.current) onProof(job.needId);
    } catch (e) {
      if (!mounted.current) return;
      if (e instanceof ApiError && (e.code === 'job_already_accepted' || e.code === 'need_already_claimed')) {
        await load({ kind: 'err', text: 'Already accepted by another verified pro.' });
      } else if (e instanceof ApiError && (e.code === 'job_profile_mismatch' || e.code === 'job_not_found'
          || e.code === 'confidentiality_required')) {
        await load();
      } else {
        setMsg({ kind: 'err', text: sayPro(e) });
      }
    } finally {
      accepting.current = false;
      if (mounted.current) setBusy(null);
    }
  };

  if (agreementOpen) {
    return <ConfidentialityScreen api={api} onAgree={() => finishAgreement(true)} onCancel={() => finishAgreement(false)} />;
  }

  return (
    <ScrollView contentContainerStyle={st.pad} keyboardShouldPersistTaps="handled">
      {jobs.some((job) => !job.preview && session?.memberId && (job.posterMemberId === session.memberId || job.acceptedProId === session.memberId))
        ? <PrivateScreen name="veripro-accepted-jobs" /> : null}
      <View style={st.titleRow}>
        <View style={st.titleFlex}><Title>Open jobs</Title></View>
        <View style={st.refreshWrap}><Button label="Refresh" kind="ghost" onPress={() => { void load(); }} /></View>
      </View>
      <Body muted>Plain dollar amounts. Tap an amount to see how it settles. Platform fee is 0%.</Body>
      <Field label="Search" value={q} onChangeText={setQ} onSubmitEditing={() => { void load(); }} placeholder="Title, area, or trade" returnKeyType="search" />
      {session?.memberId && canAcceptJobs(session.memberRole) ? null : <Chips options={['', ...TRADE_CATEGORIES]} value={trade} onChange={setTrade} labelOf={(v) => (v ? TRADE_LABEL[v] ?? v : 'All trades')} />}
      {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
      {memberStatusMessage ? <Body muted>{memberStatusMessage}</Body>
        : jobs.length === 0 ? <Body muted>No open jobs match this search.</Body> : null}
      {jobs.map((job) => {
        const ownPoster = Boolean(session?.memberId && job.posterMemberId === session.memberId);
        const ownClaim = Boolean(session?.memberId && job.acceptedProId === session.memberId);
        const preview = job.preview || (!ownPoster && !ownClaim);
        return (
          <View key={job.needId} style={st.card}>
            {preview ? (
              <View style={st.cardHead}>
                <View style={st.cardHeadText}>
                  <Text style={st.cardTitle}>{job.item != null ? String(job.quantity) + ' × ' + job.item : job.jobTitle}</Text>
                  <Text style={st.cardMeta}>{[TRADE_LABEL[job.tradeCategory] ?? job.tradeCategory, job.area ? areaLabel(job.area) : job.postalCode ? 'ZIP code: ' + job.postalCode : ''].filter(Boolean).join(' · ')}</Text>
                </View>
                <Text style={st.amount}>{amountView(job as unknown as Record<string, unknown>).text}</Text>
              </View>
            ) : <>
              <Text style={st.cardTitle}>{job.item != null ? String(job.quantity) + ' × ' + job.item : job.jobTitle}</Text>
              <Text style={st.cardMeta}>{(TRADE_LABEL[job.tradeCategory] ?? job.tradeCategory) + ' · ' + job.jurisdiction + ' · ' + (WING_LABEL[job.sourceWing] ?? job.sourceWing)}</Text>
              <AmountText sources={[job as unknown as Record<string, unknown>]} open={openAmt === job.needId} onToggle={() => setOpenAmt(toggleReveal(openAmt, job.needId))} style={st.amount} />
              <AmountReveal sources={[job as unknown as Record<string, unknown>]} open={openAmt === job.needId} style={st.reveal} />
              <Body>{job.scopeSummary}</Body>
              <Text style={st.cardMeta}>{(job.posterOrganization ?? 'Posted job') + ' · ' + (JOB_STATUS_LABEL[job.status] ?? job.status)}</Text>
            </>}
            {session?.memberId ? <Button label="Accept" onPress={() => { void accept(job); }} busy={busy === job.needId} /> : null}
            {!preview ? <Button label="Live status" kind="ghost" onPress={() => onProof(job.needId)} /> : null}
          </View>
        );
      })}
    </ScrollView>
  );
}

function PostTab({ api, session, onNeedSignIn }: { api: Api; session: SavedSession | null; onNeedSignIn: () => void }) {
  const [trade, setTrade] = useState<string>('general_contracting');
  const [title, setTitle] = useState('');
  const [area, setArea] = useState('');
  const [postalCode, setPostalCode] = useState('');
  const [scope, setScope] = useState('');
  const [usd, setUsd] = useState('');
  const [settle, setSettle] = useState('');
  const [qty, setQty] = useState('1');
  const [days, setDays] = useState('14');
  const [cancel, setCancel] = useState('30');
  const [tier, setTier] = useState('');
  const [wing, setWing] = useState('veripro');
  const [msg, setMsg] = useState<Msg>(null);
  const [busy, setBusy] = useState(false);

  const post = async () => {
    if (!session?.memberId) { setMsg({ kind: 'warn', text: 'Sign in with Xaman before posting a job.' }); onNeedSignIn(); return; }
    const built = buildJobBody({
      posterMemberId: session.memberId, tradeCategory: trade, jobTitle: title, jurisdiction: area, scopeSummary: scope,
      amountUsd: usd, unitPriceXrp: settle, quantity: qty, listingDays: days, cancelAfterDays: cancel,
      shippingTier: tier || defaultTierForTrade(trade), sourceWing: wing,
    });
    if (!built.ok) return setMsg({ kind: 'err', text: built.problem });
    setBusy(true); setMsg(null);
    try {
      const r = await api.createJob({ ...built.body, ...(postalCode.trim() ? { postalCode: postalCode.trim() } : {}) });
      setMsg({ kind: 'ok', text: 'Job posted. It stays open until a verified professional accepts it. Funds are not locked before Accept.' });
      setTitle(''); setScope(''); setUsd(''); setSettle(''); setPostalCode('');
      void r;
    } catch (e) { setMsg({ kind: 'err', text: sayPro(e) }); } finally { setBusy(false); }
  };

  return (
    <ScrollView contentContainerStyle={st.pad} keyboardShouldPersistTaps="handled">
      <Title>Post a job</Title>
      <Body muted>Enter the real dollar amount and the settlement amount separately. VeriPro does not convert between them.</Body>
      <Text style={st.label}>Trade</Text>
      <Chips options={TRADE_CATEGORIES} value={trade} onChange={setTrade} labelOf={(v) => TRADE_LABEL[v] ?? v} />
      <Field label="Job title" value={title} onChangeText={setTitle} />
      <Field label="State or area" value={area} onChangeText={setArea} />
      <Field label="ZIP code" value={postalCode} onChangeText={setPostalCode} maxLength={12} />
      <Field label="What the job needs" value={scope} onChangeText={setScope} multiline />
      <Field label="Dollar amount (USD)" value={usd} onChangeText={setUsd} keyboardType="decimal-pad" placeholder="250.00" />
      <Field label="Settlement amount per unit" value={settle} onChangeText={setSettle} keyboardType="decimal-pad" placeholder="Enter the exact amount" />
      <Field label="Quantity" value={qty} onChangeText={setQty} keyboardType="number-pad" />
      <Field label="Listing stays open (days)" value={days} onChangeText={setDays} keyboardType="number-pad" />
      <Field label="Refund after (days)" value={cancel} onChangeText={setCancel} keyboardType="number-pad" />
      <Text style={st.label}>Delivery tier</Text>
      <Chips options={SHIPPING_TIERS} value={tier || defaultTierForTrade(trade)} onChange={setTier} labelOf={(v) => TIER_LABEL[v] ?? v} />
      <Text style={st.label}>Listed from</Text>
      <Chips options={SOURCE_WINGS} value={wing} onChange={setWing} labelOf={(v) => WING_LABEL[v] ?? v} />
      {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
      <Button label="Post job" onPress={() => { void post(); }} busy={busy} />
    </ScrollView>
  );
}

function ProofTab({ api, accountApi, session, focusId, onAccount, signInRequest = 0 }: { api: Api; accountApi: ApiClient; session: SavedSession | null; focusId: string | null; onAccount: (id: string | null) => void; signInRequest?: number }) {
  usePrivateScreen('veripro-proof');
  const [jobs, setJobs] = useState<VeriProJob[]>([]);
  const [memberStatusMessage, setMemberStatusMessage] = useState('');
  const [selected, setSelected] = useState<string | null>(focusId);
  const [live, setLive] = useState<EscrowView | null>(null);
  const [consentAt, setConsentAt] = useState<string | null>(null);
  const [photoMeta, setPhotoMeta] = useState<string | null>(null);
  const [photo, setPhoto] = useState<EvidenceCommitment | null>(null);
  const [invoice, setInvoice] = useState<EvidenceCommitment | null>(null);
  const [fix, setFix] = useState<GpsFix | null>(null);
  const [msg, setMsg] = useState<Msg>(null);
  const [busy, setBusy] = useState(false);
  const [pending, setPending] = useState<{ requestId: string; requestSecret: string } | null>(null);
  const signer = useSigner();
  const [gate, setGate] = useState<'none' | 'signin' | 'link' | 'mismatch'>(() => signInRequest > 0 && !sessions.account() ? 'signin' : 'none');
  useEffect(() => { if (signInRequest > 0) setGate('signin'); }, [signInRequest]);
  const [linking, setLinking] = useState(false);

  /** Where the professional's VeriChar account sign-in stands for sending a proof. */
  const accountState = async (): Promise<'ready' | 'signin' | 'link' | 'mismatch'> => {
    if (!sessions.account()) return 'signin';
    let sec: Awaited<ReturnType<ApiClient['getSession']>>;
    try { sec = await accountApi.getSession(); } catch (e) {
      if (e instanceof ApiError && (e.status === 401 || e.status === 403)) return 'signin';
      throw e;
    }
    onAccount(sec.account.id);
    if (nextStep(sec) !== 'done' || sec.account.role !== 'vendor') return 'signin';
    const linked = linkedAddress(sec);
    if (!linked) return 'link';
    if (session?.address && linked !== session.address) return 'mismatch';
    return 'ready';
  };

  useXamanRecovered((event) => {
    if (event.request.ctx.screen !== 'veripro-proof' || event.request.kind !== 'link') return false;
    const address = recoveredLink(event);
    if (address && session?.address === address) {
      setGate('none'); setMsg({ kind: 'ok', text: 'Linked. Tap Send proof again.' });
    } else {
      setMsg({ kind: 'warn', text: 'Linking did not finish. Try again.' });
    }
    return true;
  });

  const linkMine = async () => {
    if (!session?.address) return setMsg({ kind: 'warn', text: 'Sign in with Xaman first.' });
    setLinking(true); setMsg(null);
    try {
      const r = await linkAccount(accountApi, signer, session.address, { screen: 'veripro-proof' });
      if (r.state === 'linked') { setGate('none'); setMsg({ kind: 'ok', text: 'Linked. Tap Send proof again.' }); }
      else if (r.state !== 'deferred') setMsg({ kind: 'warn', text: r.state === 'cancelled' ? 'Linking cancelled. You can try again.' : 'Linking did not finish. Try again.' });
    } finally { setLinking(false); }
  };

  useEffect(() => { if (focusId) setSelected(focusId); }, [focusId]);

  const loadMine = async () => {
    try {
      const query: Record<string, string> = {};
      if (session?.memberId) query.acceptedProId = session.memberId;
      const r = await api.listJobs(session?.memberId ? query : {});
      setJobs(r.jobs);
      setMemberStatusMessage(r.memberStatusMessage ?? '');
      if (r.memberStatusMessage) {
        setSelected(null);
        setDetail(null);
        setLive(null);
      }
      if (!selected && r.jobs[0]) setSelected(r.jobs[0].needId);
    } catch (e) { setMsg({ kind: 'err', text: sayPro(e) }); }
  };
  useEffect(() => { void loadMine(); }, [session?.memberId]);

  const refresh = async (id: string) => {
    try {
      const r = await api.getJob(id);
      if (r.job.preview) { setLive(null); return; }
      // Charity needs store escrow on the need itself and have no native VeriPro job row.
      if (r.job.posterMemberId == null) {
        setLive(r.job as unknown as EscrowView);
        return;
      }
      setLive(await api.escrow(id));
    } catch (e) { setMsg({ kind: 'err', text: sayPro(e) }); }
  };
  useEffect(() => { if (selected) void refresh(selected); }, [selected]);

  const [detail, setDetail] = useState<{ id: string; job: VeriProJob } | null>(null);
  const [detailRevision, setDetailRevision] = useState(0);
  const [renewAgreement, setRenewAgreement] = useState(false);
  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout> | null = null;
    setDetail(null);
    if (selected && session?.memberId) {
      const fetchDetail = async () => {
        try {
          const r = await api.getJob(selected);
          if (active) setDetail({ id: selected, job: r.job });
        } catch (e) {
          if (!active) return;
          setDetail(null);
          if (!(e instanceof ApiError) || e.status === 0 || e.status === 408 || e.status === 429 || e.status >= 500) {
            timer = setTimeout(() => { void fetchDetail(); }, 5000);
          }
        }
      };
      void fetchDetail();
    }
    return () => { active = false; if (timer) clearTimeout(timer); };
  }, [selected, session?.memberId, detailRevision, api]);

  const clearPrivate = () => { setConsentAt(null); setPhotoMeta(null); setPhoto(null); setFix(null); };

  // One tap: live camera photo, then one foreground location fix. No background tracking.
  const captureDropOff = async () => {
    if (!session) return setMsg({ kind: 'warn', text: 'Sign in with Xaman before taking a drop-off photo.' });
    if (!consentAt) return setMsg({ kind: 'err', text: 'First tick “I agree” above.' });
    const f = await takePhoto(); if (!f) return;
    const r = await hashLivePhotoThenDelete(fileIO, f);
    setPhotoMeta(r.photoMetadataSha256);
    setPhoto(r.commitment);
    try {
      const g = await currentFix();
      if (!g) {
        setFix(null);
        return setMsg({ kind: 'err', text: 'Photo checked and deleted, but location is off for VeriPro. Allow it “While using the app” and tap Take drop-off photo again.' });
      }
      setFix(g);
      setMsg({ kind: 'ok', text: 'Drop-off photo and live location checked (about ' + Math.round(g.accuracyMeters) + ' m). Photo deleted from this phone.' });
    } catch (e) { setFix(null); setMsg({ kind: 'err', text: sayPro(e) }); }
  };

  const addInvoice = async () => {
    const f = await pickFile(); if (!f) return;
    const c = await hashFileThenDelete(fileIO, f, 'invoice');
    setInvoice(c);
    setMsg({ kind: 'ok', text: 'Invoice added. Only its fingerprint is kept.' });
  };

  const send = async () => {
    const escrowId = live?.escrow?.id;
    if (!escrowId || !consentAt || !photoMeta || !fix || !photo) return setMsg({ kind: 'err', text: 'Take the drop-off photo first, and wait until funds are locked for this job.' });
    if (!invoice) return setMsg({ kind: 'err', text: 'Add the invoice (required).' });
    if (!session) return setMsg({ kind: 'warn', text: 'Sign in with Xaman before sending a proof.' });
    setBusy(true); setMsg(null);
    try {
      const state = await accountState();
      if (state !== 'ready') {
        setGate(state);
        setMsg({ kind: 'warn', text: state === 'link' ? 'Link the Xaman account you signed in with, then send the proof again. Nothing was sent.' : state === 'mismatch' ? VERIPRO_COPY.account_mismatch! : 'Before sending a proof, finish your VeriChar sign-in (passcode and 2-step) below. Nothing was sent.' });
        return;
      }
      setGate('none');
      const deliveredAt = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
      const location = buildLocationBlock({ consentAcceptedAt: consentAt, gps: fix, photoMetadataSha256: photoMeta });
      // Confirm it's you for every proof: the API spends one fresh step-up per proof (single use).
      if (!(await signer.confirmItsYou({ action: 'proof_submit', resourceId: escrowId }))) { setMsg({ kind: 'warn', text: 'Not sent: confirm it’s you with your passcode or a 2-step code first.' }); return; }
      const submit = () => api.submitProof(escrowId, { evidence: [invoice, photo], deliveredAt, location });
      let started: Awaited<ReturnType<typeof submit>>;
      try { started = await submit(); } catch (e) {
        if (!(e instanceof ApiError && e.isStepUpRequired) || !(await signer.confirmItsYou({ action: 'proof_submit', resourceId: escrowId }))) throw e;
        started = await submit();
      }
      setPending({ requestId: started.requestId, requestSecret: started.requestSecret });
      if (started.xaman?.signUrl) await openUrl(assertSafeXamanSignUrl(started.xaman.signUrl));
      setMsg({ kind: 'info', text: 'Sign the proof in Xaman, then tap “I’ve signed, continue”. This sends no money.' });
      clearPrivate();
    } catch (e) {
      const code = e instanceof ApiError ? e.code : '';
      if (code === 'account_security_required' || code === 'account_session_required' || code === 'second_factor_required' || code === 'passcode_verification_required') setGate('signin');
      else if (code === 'wallet_link_required') setGate('link');
      else if (code === 'account_mismatch') setGate('mismatch');
      setMsg({ kind: 'err', text: sayPro(e) });
    } finally { setBusy(false); }
  };

  const finish = async () => {
    if (!pending) return;
    setBusy(true);
    try {
      const r = await api.finishProof(pending.requestId, pending.requestSecret);
      if (r.pending) setMsg({ kind: 'info', text: 'Waiting for Xaman…' });
      else { setPending(null); setMsg({ kind: 'ok', text: 'Proof sent.' }); if (selected) await refresh(selected); }
    } catch (e) { setMsg({ kind: 'err', text: sayPro(e) }); } finally { setBusy(false); }
  };

  useEffect(() => {
    const sub = AppState.addEventListener('change', (s) => { if (s === 'active' && pending) void finish(); });
    return () => sub.remove();
  }, [pending]);

  const releaseId = jobs.find(function (j): boolean {
    return Boolean(selected && session?.memberId && j.needId === selected && j.posterMemberId == null
      && j.acceptedProId === session.memberId && j.status === 'accepted' && !j.escrow);
  })?.needId ?? null;

  if (renewAgreement) {
    return <ConfidentialityScreen api={api}
      onAgree={() => { setRenewAgreement(false); setDetailRevision((n) => n + 1); }}
      onCancel={() => setRenewAgreement(false)} />;
  }

  const acceptedDetail = detail && detail.id === selected && !detail.job.preview
    && session?.memberId && (detail.job.acceptedProId === session.memberId || detail.job.posterMemberId === session.memberId)
    ? detail.job : null;
  const needsAgreement = Boolean(detail && detail.id === selected && detail.job.confidentialityRequired);

  return (
    <ScrollView contentContainerStyle={st.pad} keyboardShouldPersistTaps="handled">
      <Title>Drop-off proof</Title>
      {memberStatusMessage ? <Body muted>{memberStatusMessage}</Body> : null}
      <Body muted>One tap takes the drop-off photo and checks your location once, while the app is open.</Body>
      {jobs.map((j) => (
        <Pressable key={j.needId} onPress={() => setSelected(j.needId)} accessibilityRole="button" accessibilityState={{ selected: selected === j.needId }} style={[st.card, selected === j.needId && st.cardOn]}>
          <Text style={st.cardTitle}>{j.jobTitle}</Text>
          <Body muted>{JOB_STATUS_LABEL[j.status] ?? j.status}</Body>
        </Pressable>
      ))}
      {acceptedDetail ? (
        <View style={{ gap: 4 }}>
          <PrivateScreen name="veripro-accepted-job" />
          {acceptedDetail.posterOrganization ? <Text style={st.cardTitle}>{acceptedDetail.posterOrganization}</Text> : null}
          {acceptedDetail.jurisdiction ? <Body>{acceptedDetail.jurisdiction}</Body> : null}
          {acceptedDetail.postalCode && !String(acceptedDetail.jurisdiction || '').includes(acceptedDetail.postalCode)
            ? <Body>{'ZIP code: ' + acceptedDetail.postalCode}</Body> : null}
          {acceptedDetail.scopeSummary ? <Body muted>{acceptedDetail.scopeSummary}</Body> : null}
        </View>
      ) : null}
      {needsAgreement ? (
        <Button label={CONFIDENTIALITY_AGREEMENT.text.slice(0, CONFIDENTIALITY_AGREEMENT.text.indexOf('\n'))} onPress={() => setRenewAgreement(true)} />
      ) : null}
      {selected ? <Button label="Check live status" kind="ghost" onPress={() => { void refresh(selected); setDetailRevision((n) => n + 1); }} /> : null}
      {releaseId ? (
        <Button label="Release claim" kind="ghost" busy={busy} disabled={busy} onPress={() => {
          const id = releaseId;
          setBusy(true); setMsg(null);
          void (async () => {
            try {
              await api.releaseClaim(id);
              setSelected(null); setLive(null);
              await loadMine();
            } catch (e) {
              setMsg({ kind: 'err', text: sayPro(e) });
              await loadMine();
            } finally { setBusy(false); }
          })();
        }} />
      ) : null}
      <Note kind="info">{escrowStatusLine(live)}</Note>
      {live?.destinationTag != null ? <Body muted>{'Gift tag ' + String(live.destinationTag)}</Body> : null}
      <Check label={CONSENT_TEXT.vendor.title} value={!!consentAt} onChange={(v) => { if (v) setConsentAt(new Date().toISOString().replace(/\.\d{3}Z$/, 'Z')); else clearPrivate(); }} />
      <Body muted>{CONSENT_TEXT.vendor.note}</Body>
      <Button label={photoMeta && fix ? 'Drop-off photo & location checked ✓ (retake)' : 'Take drop-off photo'} onPress={() => { void captureDropOff(); }} />
      <Button label={invoice ? 'Invoice added ✓' : 'Add invoice'} kind="ghost" onPress={() => { void addInvoice(); }} />
      <Button label="Send proof" onPress={() => { void send(); }} busy={busy} disabled={!photoMeta || !fix} />
      {pending ? <Button label="I've signed, continue" kind="ghost" onPress={() => { void finish(); }} /> : null}
      {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
      {gate === 'signin' ? (
        <View style={st.card}>
          <Body>Sending a proof needs your VeriChar sign-in with a passcode and 2-step check. Your photo stays on this phone only as its fingerprint.</Body>
          <AccountSignIn api={accountApi} role="vendor" onAccount={onAccount} onReady={() => { setGate('none'); setMsg({ kind: 'ok', text: 'Signed in. Tap Send proof again.' }); }} onSessionExpired={() => { void sessions.clearAccount().catch(() => undefined); onAccount(null); }} />
          <Button label="Not now" kind="ghost" onPress={() => setGate('none')} />
        </View>
      ) : null}
      {gate === 'link' ? (
        <View style={st.card}>
          <Body>Link the Xaman account you signed in with to your VeriChar sign-in once. Nothing is sent and there is no fee.</Body>
          <Button label="Link in Xaman" busy={linking} onPress={() => { void linkMine(); }} />
          <Button label="Not now" kind="ghost" onPress={() => setGate('none')} />
        </View>
      ) : null}
      {gate === 'mismatch' ? (
        <View style={st.card}>
          <Note kind="warn">{VERIPRO_COPY.account_mismatch}</Note>
          <Button label="Use a different VeriChar sign-in" kind="ghost" onPress={() => { void sessions.clearAccount().then(() => setGate('signin')); }} />
        </View>
      ) : null}
    </ScrollView>
  );
}

const WALLET_PROOF_KEY = 'vc.veriproWalletProof';

function AccountTab({ api, accountApi, session, onSession, active, onPayoutSaved }: { api: Api; accountApi: ApiClient; session: SavedSession | null; onSession: (s: SavedSession | null) => Promise<void>; active?: boolean; onPayoutSaved?: () => void }) {
  const [role, setRole] = useState<MemberRole>('professional');
  const [org, setOrg] = useState('');
  const [trade, setTrade] = useState<string>('electrical');
  const [area, setArea] = useState('');
  const [address, setAddress] = useState('');
  const [provenWallet, setProvenWalletState] = useState<{ address: string; walletProofToken: string; expiresAt: string } | null>(null);
  const [registeredWithProof, setRegisteredWithProof] = useState(false);
  const walletProofChanged = useRef(false);
  // The proven-wallet registration survives an app restart (SecureStore only) until it expires or is used.
  const setProvenWallet = (next: { address: string; walletProofToken: string; expiresAt: string } | null) => {
    walletProofChanged.current = true;
    setProvenWalletState(next);
    if (next) void saveItem(WALLET_PROOF_KEY, JSON.stringify(next)).catch(() => undefined);
    else void deleteItem(WALLET_PROOF_KEY).catch(() => undefined);
  };
  useEffect(() => {
    let alive = true;
    void (async () => {
      try {
        const raw = await loadItem(WALLET_PROOF_KEY);
        if (!raw) return;
        const saved = JSON.parse(raw) as { address?: unknown; walletProofToken?: unknown; expiresAt?: unknown };
        const valid = typeof saved?.address === 'string' && typeof saved?.walletProofToken === 'string'
          && typeof saved?.expiresAt === 'string' && Date.parse(saved.expiresAt) > Date.now();
        if (!valid) { await deleteItem(WALLET_PROOF_KEY).catch(() => undefined); return; }
        if (alive && !walletProofChanged.current && !currentSession.current) {
          setProvenWalletState({ address: saved.address as string, walletProofToken: saved.walletProofToken as string, expiresAt: saved.expiresAt as string });
          setAddress(saved.address as string);
        }
      } catch {
        await deleteItem(WALLET_PROOF_KEY).catch(() => undefined);
      }
    })();
    return () => { alive = false; };
    // Runs once on mount.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  useEffect(() => {
    if (!provenWallet) return;
    const left = Date.parse(provenWallet.expiresAt) - Date.now();
    if (!(left > 0)) { setProvenWallet(null); return; }
    const timer = setTimeout(() => setProvenWallet(null), Math.min(left, 2_147_000_000));
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [provenWallet]);
  const [source, setSource] = useState<string>('state_contractor_license');
  const [recordId, setRecordId] = useState('');
  const [sourceUrl, setSourceUrl] = useState('');
  const [email, setEmail] = useState('');
  const [memberId, setMemberId] = useState<string | null>(null);
  const [emailCode, setEmailCode] = useState('');
  const [shownCode, setShownCode] = useState<string | null>(null);
  const [msg, setMsg] = useState<Msg>(null);
  const [regMsg, setRegMsg] = useState<Msg>(null);
  const [busy, setBusy] = useState(false);
  const [sheet, setSheet] = useState<{ signUrl: string; expiresAt: string } | null>(null);
  const [sheetStatus, setSheetStatus] = useState<string | null>(null);
  const [checking, setChecking] = useState(false);
  const [profile, setProfile] = useState<VeriProMember | null>(null);
  const [readAgreement, setReadAgreement] = useState(false);
  const pendingRef = useRef<PendingRequest | null>(null);
  const cancellingRef = useRef(false);

  const currentSession = useRef(session);
  currentSession.current = session;
  const signInRevision = useRef(0);
  const signingIn = useRef(false);
  const stepUpBridge = useContext(XamanStepUpContext);
  const stepUpBridgeRef = useRef(stepUpBridge);
  stepUpBridgeRef.current = stepUpBridge;
  const xamanSession = useMemo(() => createXamanSession({
    persistActiveResults: true,
    migrateActive: migrateXamanPending,
    ownsActive: (rec) => rec.ctx?.screen === 'veripro-signin',
    identity: () => {
      const current = currentSession.current;
      return current
        ? { accountId: current.memberId ?? null, role: current.memberRole ?? 'veripro' }
        : { accountId: null, role: 'veripro' };
    },
    requestStepUp: async (rec) => stepUpBridgeRef.current ? stepUpBridgeRef.current.request(rec) : false,
    clearIf: async (id) => {
      if (pendingRef.current?.requestId === id) pendingRef.current = null;
      await clearXamanPending(id);
    },
    save: async (rec) => { pendingRef.current = rec; await saveItem('vc.xamanPending', JSON.stringify(rec)); },
    load: async () => {
      try {
        const v = await loadItem('vc.xamanPending');
        const parsed = v ? (JSON.parse(v) as PendingRequest) : null;
        if (parsed) pendingRef.current = parsed;
        return parsed;
      } catch {
        return pendingRef.current;
      }
    },
    clear: async () => { pendingRef.current = null; await deleteItem('vc.xamanPending'); },
    checkLater: {
      load: () => loadXamanCheckLater('veripro'),
      loadOther: () => loadOtherXamanCheckLater('veripro'),
      save: (items) => saveXamanCheckLater(items, 'veripro'),
      onReset: (fn) => { onXamanCheckLaterReset(fn); },
    },
    openUrl,
    finish: async (rec) => {
      const r = await api.xamanPoll(rec.requestId, rec.requestSecret);
      if (r.pending) {
        const resolved = (r as { payloadResolved?: unknown }).payloadResolved;
        return { pending: true as const, ...(typeof resolved === 'boolean' ? { payloadResolved: resolved } : {}) };
      }
      const { pending: _p, ...rest } = r;
      return { pending: false as const, ...rest };
    },
  }), [api]);

  const onXamanOutcome = useCallback(async (o: Outcome) => {
    if (o.state === 'none' || o.state === 'foreign_link') return;
    let remaining: PendingRequest | null = null;
    if (o.state === 'pending' || o.state === 'busy' || o.state === 'step_up' || (o.state === 'error' && !o.cleared)) {
      try { remaining = await xamanSession.load(); } catch { remaining = null; }
      if (!remaining && (o.state === 'pending' || o.state === 'busy' || o.state === 'step_up')) return;
    }
    if (o.state === 'pending' || o.state === 'busy') {
      if (remaining?.signUrl) setSheet((cur) => cur ?? { signUrl: remaining!.signUrl!, expiresAt: remaining!.expiresAt });
      setSheetStatus(veriproXamanCopy(o));
      return;
    }
    if (o.state === 'done') {
      const r = o.result as {
        session?: { token: string; expiresAt: string; address: string };
        member?: VeriProMember;
        needsRegistration?: boolean;
        registration?: { xrplAddress: string; walletProofToken: string; expiresAt: string };
      };
      setSheet(null); setSheetStatus(null);
      if (r?.needsRegistration && r.registration?.xrplAddress && r.registration?.walletProofToken) {
        setProvenWallet({ address: r.registration.xrplAddress, walletProofToken: r.registration.walletProofToken, expiresAt: r.registration.expiresAt });
        setAddress(r.registration.xrplAddress);
        setMsg(null);
        setRegMsg(null);
        return;
      }
      if (!r?.session || !r?.member) { setMsg({ kind: 'warn', text: 'Sign-in did not finish. Start again.' }); return; }
      setProvenWallet(null);
      await onSession({ token: r.session.token, expiresAt: r.session.expiresAt, address: r.session.address, memberId: r.member.id, memberRole: r.member.memberRole, organizationName: r.member.organizationName });
      setProfile(r.member);
      setMsg({ kind: 'ok', text: 'Signed in.' });
      return;
    }
    if (o.state === 'error' && !o.cleared && remaining) {
      if (remaining.signUrl) setSheet((cur) => cur ?? { signUrl: remaining.signUrl!, expiresAt: remaining.expiresAt });
      setSheetStatus(veriproXamanCopy(o));
      return;
    }
    setSheet(null); setSheetStatus(null);
    setMsg({ kind: o.state === 'rejected' || o.state === 'expired' ? 'warn' : 'err', text: veriproXamanCopy(o) });
  }, [onSession, xamanSession]);

  const deliverXamanOutcome = useCallback(async (o: Outcome) => {
    if (isTerminalXamanOutcome(o)) {
      if (!mountedAccount.current) { await xamanSession.releaseOutcome(o); return; }
      await onXamanOutcome(o);
      await xamanSession.acknowledgeDeliveredOutcome(o);
      return;
    }
    await onXamanOutcome(o);
  }, [onXamanOutcome, xamanSession]);

  useXamanReturn(xamanSession, (o) => { void deliverXamanOutcome(o).catch(() => undefined); }, !session, false);
  const recoverSignIn = useRef<(event: RecoveredSignature) => Promise<void>>(async () => undefined);
  const mountedAccount = useRef(true);
  recoverSignIn.current = async (event) => {
    const revision = signInRevision.current;
    let reset = false;
    const unsubscribe = onXamanCheckLaterReset(() => { reset = true; });
    try {
      const allowed = await xamanSession.canRecover(event.request.requestId);
      const stored = await loadItem('vc.portalSession');
      if (!mountedAccount.current || reset || signingIn.current) return;
      if (!allowed || revision !== signInRevision.current || currentSession.current || stored) {
        if (allowed && revision === signInRevision.current && !event.discarded && (currentSession.current || stored)) {
          const existing = currentSession.current ?? (JSON.parse(stored!) as SavedSession);
          if (!existing.memberId || !(Date.parse(existing.expiresAt) > Date.now())) {
            setMsg({ kind: 'warn', text: 'Sign-in did not finish. Start again.' });
          } else {
            try {
              const fresh = await api.getMember(existing.memberId);
              if (!mountedAccount.current || reset || revision !== signInRevision.current) return;
              if (!fresh?.member || fresh.member.id !== existing.memberId) throw new ApiError(401, 'unauthorized');
              setProfile(fresh.member);
            } catch (err) {
              if (!mountedAccount.current || reset) return;
              if (!(err instanceof ApiError) || err.status !== 401) return;
              setMsg({ kind: 'warn', text: 'Sign-in did not finish. Start again.' });
            }
          }
        }
        await xamanSession.acknowledgeDelivered(event.request.requestId);
        return;
      }
      if (event.discarded) {
        await onXamanOutcome(event.result as Outcome);
        if (!reset) await xamanSession.acknowledgeDelivered(event.request.requestId);
        return;
      }
      const r = event.result as {
        session?: { token: string; expiresAt: string; address: string };
        member?: VeriProMember;
        needsRegistration?: boolean;
        registration?: { xrplAddress: string; walletProofToken: string; expiresAt: string };
      };
      const hasRegistration = Boolean(r?.needsRegistration && r.registration?.xrplAddress && r.registration?.walletProofToken);
      if (!hasRegistration && (!r?.session || !r?.member)) {
        // The server issues a VeriPro session only once. After a relaunch without a session, return to sign-in.
        setSheet(null); setSheetStatus(null);
        setMsg({ kind: 'warn', text: 'Sign-in did not finish. Start again.' });
        if (!reset) await xamanSession.acknowledgeDelivered(event.request.requestId);
        return;
      }
      await onXamanOutcome({ state: 'done', result: event.result });
      if (!reset) await xamanSession.acknowledgeDelivered(event.request.requestId);
    } catch {
      // If the current session or request cannot be read, do not replace it.
    } finally {
      unsubscribe();
    }
  };
  useEffect(() => {
    mountedAccount.current = true;
    const unsubscribe = xamanSession.onRecovered((e) => { void recoverSignIn.current(e); });
    return () => { mountedAccount.current = false; unsubscribe(); };
  }, [xamanSession]);

  const register = async () => {
    const built = buildRegisterBody({ memberRole: role, organizationName: org, tradeCategory: trade, jurisdiction: area, xrplAddress: address, walletProofToken: provenWallet?.walletProofToken, recordSource: source, recordId, sourceUrl, contactEmail: email });
    if (!built.ok) return setRegMsg({ kind: 'err', text: built.problem });
    setBusy(true); setRegMsg(null);
    try {
      const r = await api.register(built.body);
      setMemberId(r.member.id);
      setRegisteredWithProof(!!provenWallet);
      setProvenWallet(null);
      setShownCode(r.emailVerification.testChallengeToken ?? null);
      setRegMsg({ kind: 'ok', text: 'Registration received. Confirm your email, then wait for review. You can sign in with Xaman after you are verified.' });
    } catch (e) {
      if (e instanceof ApiError && (e.code === 'xaman_expired' || e.code === 'wallet_proof_failed' || e.code === 'device_proof_invalid' || e.code === 'device_proof_required')) {
        setProvenWallet(null);
      }
      setRegMsg({ kind: 'err', text: sayPro(e) });
    } finally { setBusy(false); }
  };

  const confirmEmail = async () => {
    if (!memberId) return;
    setBusy(true); setRegMsg(null);
    try {
      await api.verifyEmail(memberId, emailCode.trim());
      setRegMsg({ kind: 'ok', text: 'Email confirmed. A reviewer checks your public record before you can sign in.' });
    } catch (e) { setRegMsg({ kind: 'err', text: sayPro(e) }); } finally { setBusy(false); }
  };

  const signIn = async () => {
    signInRevision.current++;
    signingIn.current = true;
    setBusy(true); setMsg(null);
    try {
      const started = await api.xamanStart();
      const rec: PendingRequest = {
        kind: 'portal',
        requestId: started.requestId,
        requestSecret: started.requestSecret,
        expiresAt: started.expiresAt,
        ctx: { screen: 'veripro-signin' },
        signUrl: started.signUrl,
      };
      setSheet({ signUrl: started.signUrl, expiresAt: started.expiresAt });
      setSheetStatus(null);
      await xamanSession.start(rec, started.signUrl);
      setMsg({ kind: 'info', text: 'Approve the sign-in in Xaman, then come back here.' });
    } catch (e) {
      setSheet(null); setSheetStatus(null);
      setMsg({ kind: 'err', text: sayPro(e) });
    } finally { signingIn.current = false; setBusy(false); }
  };

  const signOut = async () => {
    signInRevision.current++;
    setProvenWallet(null);
    setRegisteredWithProof(false);
    setAddress('');
    const clearingXaman = clearAllXamanRequests();
    void clearingXaman.catch(() => undefined);
    try { if (session) await api.logout(); } catch { /* local sign-out still clears this phone */ }
    // Also end the companion VeriChar account session (vcas_) so no stale step-up session lingers on this phone.
    try { if (sessions.account()) await accountApi.logout(); } catch { /* cleared locally below either way */ }
    await clearingXaman.catch(() => undefined);
    await sessions.clearAccount();
    await clearAllXamanRequests();
    try {
      await deleteItem(WALLET_PROOF_KEY).catch(() => deleteItem(WALLET_PROOF_KEY));
    } finally {
      await onSession(null);
    }
    setProfile(null);
    setReadAgreement(false);
    setMsg({ kind: 'ok', text: 'Signed out.' });
  };

  if (session && readAgreement) {
    return <ConfidentialityScreen api={api} readOnly onAgree={() => setReadAgreement(false)} onCancel={() => setReadAgreement(false)} />;
  }

  if (session) {
    return (
      <ScrollView contentContainerStyle={st.pad}>
        <Title>Account</Title>
        <Body>{session.organizationName ?? 'Signed in'}</Body>
        <Body muted>{(session.memberRole ? ROLE_LABEL[session.memberRole as MemberRole] ?? session.memberRole : 'Member') + (profile?.status ? ' · ' + profile.status : '')}</Body>
        <Body muted>Signed in with Xaman. VeriPro never holds funds.</Body>
        {canAcceptJobs(session.memberRole) ? <PayoutRange key={session.memberId ?? session.token} api={api} active={active} onSaved={onPayoutSaved} /> : null}
        <Button label={CONFIDENTIALITY_AGREEMENT.text.slice(0, CONFIDENTIALITY_AGREEMENT.text.indexOf('\n'))} kind="ghost" onPress={() => setReadAgreement(true)} />
        {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
        <Button label="Sign out" kind="ghost" onPress={() => { void signOut(); }} />
      </ScrollView>
    );
  }

  const registerSection = (
    <>
      <Title>Register</Title>
      {provenWallet ? <Body muted>New members register with a public record and an email first.</Body> : null}
      <Text style={st.label}>I am a</Text>
      <Chips options={MEMBER_ROLES} value={role} onChange={(v) => setRole(v as MemberRole)} labelOf={(v) => ROLE_LABEL[v as MemberRole] ?? v} />
      <Field label="Name" value={org} onChangeText={setOrg} />
      <Text style={st.label}>Trade</Text>
      <Chips options={TRADE_CATEGORIES} value={trade} onChange={setTrade} labelOf={(v) => TRADE_LABEL[v] ?? v} />
      <Field label="State or area" value={area} onChangeText={setArea} />
      <Field label="Your Xaman address" value={provenWallet ? provenWallet.address : address} onChangeText={provenWallet ? undefined : setAddress} editable={!provenWallet} autoCapitalize="none" autoCorrect={false} placeholder="Starts with r" />
      <Text style={st.label}>Public record</Text>
      <Chips options={PUBLIC_RECORD_SOURCES} value={source} onChange={setSource} labelOf={(v) => RECORD_LABEL[v] ?? v} />
      <Field label="Public record number" value={recordId} onChangeText={setRecordId} />
      <Field label="Public record link (https, optional)" value={sourceUrl} onChangeText={setSourceUrl} autoCapitalize="none" />
      <Field label="Email" value={email} onChangeText={setEmail} autoCapitalize="none" keyboardType="email-address" />
      <Button label="Register" onPress={() => { void register(); }} busy={busy} />
      {memberId ? (
        <>
          {shownCode ? <Body muted>{'Email code for this Testnet pilot: ' + shownCode}</Body> : <Body muted>Enter the code sent to your email.</Body>}
          <Field label="Email code" value={emailCode} onChangeText={setEmailCode} autoCapitalize="none" />
          <Button label="Confirm email" kind="ghost" onPress={() => { void confirmEmail(); }} />
        </>
      ) : null}
      {regMsg ? <Note kind={regMsg.kind}>{regMsg.text}</Note> : null}
    </>
  );

  const signInSection = (
    <>
      <Title>Sign in with Xaman</Title>
      <Body muted>Verified members sign in with Xaman. New members register with a public record and an email first.</Body>
      <Button label="Sign in with Xaman" onPress={() => { void signIn(); }} busy={busy} />
      {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
    </>
  );

  return (
    <ScrollView contentContainerStyle={st.pad} keyboardShouldPersistTaps="handled">
      {active !== false ? <PrivateScreen name="veripro-signin" /> : null}
      {provenWallet || registeredWithProof ? registerSection : signInSection}
      <XamanSheet
        visible={!!sheet}
        purpose="Approve the sign-in in Xaman, then come back here."
        expiresAt={sheet?.expiresAt ?? null}
        status={sheetStatus}
        busy={checking}
        onOpen={async () => {
          const o = await xamanSession.reopen();
          if (o.state === 'opened') return true;
          await deliverXamanOutcome(o);
          return false;
        }}
        onCheck={() => { setChecking(true); void xamanSession.resolvePending('manual').then((o) => deliverXamanOutcome(o)).finally(() => setChecking(false)); }}
        onCancel={() => {
          if (cancellingRef.current) { void xamanSession.tryCancel().catch(() => undefined); return; }
          cancellingRef.current = true;
          setChecking(true);
          void xamanSession.tryCancel()
            .then((o) => {
              if (o.state === 'done' || o.state === 'rejected' || o.state === 'expired' || (o.state === 'error' && o.cleared)) return deliverXamanOutcome(o);
              setSheet(null); setSheetStatus(null);
              if (o.state === 'cancelled') setMsg({ kind: 'warn', text: 'Sign-in was cancelled. You can start again.' });
              return undefined;
            })
            .catch(async () => {
              try { await xamanSession.cancel(); } catch { /* retain storage and close the sheet */ }
              setSheet(null); setSheetStatus(null);
            })
            .finally(() => { cancellingRef.current = false; setChecking(false); });
        }}
      />

      <View style={st.divider} />
      {provenWallet || registeredWithProof ? signInSection : registerSection}
    </ScrollView>
  );
}

const st = StyleSheet.create({
  root: { flex: 1, backgroundColor: entryTheme.bg },
  lockCover: { position: 'absolute', top: 0, right: 0, bottom: 0, left: 0, backgroundColor: entryTheme.bg, opacity: 1, zIndex: 100, elevation: 100 },
  header: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', paddingHorizontal: 14, paddingVertical: 11, gap: 10, borderBottomWidth: 1, borderColor: theme.line },
  brand: { flexDirection: 'row', alignItems: 'center', gap: 9, flex: 1, minWidth: 0 },
  logo: { width: 26, height: 26, flexShrink: 0 },
  brandWrap: { flex: 1, minWidth: 0 },
  brandName: { color: theme.ink, fontFamily: theme.font.heading, fontSize: 19, lineHeight: 22, letterSpacing: -0.2, includeFontPadding: false },
  brandSmall: { color: theme.champ, fontFamily: theme.font.medium, fontSize: 11, lineHeight: 14, letterSpacing: 1.1, textTransform: 'uppercase', includeFontPadding: false },
  body: { flex: 1 },
  center: { padding: theme.space.side, gap: 12, alignItems: 'stretch' },
  pad: { paddingHorizontal: theme.space.side, paddingTop: 14, paddingBottom: 28, gap: 10 },
  footer: { padding: theme.space.side },
  titleRow: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', gap: 10 },
  titleFlex: { flex: 1, minWidth: 0 },
  refreshWrap: { flexShrink: 0 },
  divider: { height: 1, backgroundColor: theme.line, marginVertical: 6 },
  tabs: { flexDirection: 'row', borderTopWidth: 1, borderColor: theme.line2, backgroundColor: theme.bg2 },
  tab: { flex: 1, minHeight: 54, alignItems: 'center', justifyContent: 'center', paddingHorizontal: 4, borderTopWidth: 2, borderTopColor: 'transparent' },
  tabOn: { borderTopColor: theme.champ },
  tabText: { color: theme.muted, fontFamily: theme.font.medium, fontSize: 13.5 },
  tabTextOn: { color: theme.ink, fontFamily: theme.font.semibold },
  chipsBar: { alignSelf: 'stretch', borderRadius: theme.radius.card, backgroundColor: entryTheme.bg2, padding: 4, overflow: 'hidden' },
  chipPartial: { opacity: 0 },
  chipsScroll: { flexGrow: 0, flexShrink: 0 },
  chipsTrack: { height: 3, marginHorizontal: 8, marginTop: 4, marginBottom: 3, borderRadius: 2, backgroundColor: entryTheme.line2, overflow: 'hidden' },
  chipsThumb: { height: 3, borderRadius: 2, backgroundColor: entryTheme.muted },
  chips: { flexDirection: 'row', alignItems: 'center', gap: 4, paddingRight: 8 },
  chip: { minHeight: theme.minTarget, paddingHorizontal: 14, borderRadius: theme.radius.field, borderWidth: 0, backgroundColor: 'transparent', alignItems: 'center', justifyContent: 'center', flexShrink: 0 },
  chipOn: { backgroundColor: 'rgba(159,180,211,.18)' },
  chipText: { color: entryTheme.muted, fontFamily: theme.font.medium, fontSize: 15 },
  chipTextOn: { color: entryTheme.green, fontFamily: theme.font.semibold },
  pressed: { opacity: 0.78 },
  card: { borderBottomWidth: 1, borderColor: theme.line2, backgroundColor: 'transparent', paddingVertical: 16, gap: 8, alignItems: 'stretch', alignSelf: 'stretch' },
  cardOn: { backgroundColor: 'rgba(25,195,125,.08)' },
  cardHead: { flexDirection: 'row', alignItems: 'flex-start', justifyContent: 'space-between', gap: 12 },
  cardHeadText: { flex: 1, minWidth: 0, gap: 3 },
  cardTitle: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 16, lineHeight: 21 },
  cardMeta: { color: theme.muted, fontFamily: theme.font.body, fontSize: 13.5, lineHeight: 18 },
  amount: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 18, lineHeight: 22, flexShrink: 0 },
  reveal: { color: theme.cy, fontFamily: theme.font.medium, fontSize: 14 },
  label: { color: theme.muted, fontFamily: theme.font.medium, fontSize: 12.5 },
  lockup: { flexDirection: 'row', alignItems: 'center', gap: 8, paddingHorizontal: 20, paddingTop: 4, paddingBottom: 4 },
  lockupCentered: { flexDirection: 'column', justifyContent: 'center', alignItems: 'center', gap: 6, paddingTop: 18, paddingBottom: 8 },
  lockupLogo: { width: 44, height: 38, flexShrink: 0 },
  lockupName: { color: entryTheme.ink, fontFamily: theme.font.heading, fontSize: 28, lineHeight: 32, letterSpacing: 0.2 },
  lockupSub: { color: entryTheme.green, fontFamily: theme.font.semibold, fontSize: 12, lineHeight: 16, letterSpacing: 1.6, textTransform: 'uppercase' },
});
