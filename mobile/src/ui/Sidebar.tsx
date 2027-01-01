/**
 * Slide-over sidebar navigation for VeriChar Companion.
 * Keeps the main workspace focused on one task while giving one-tap access to:
 *   1. Account (signed-in VeriChar identity, security settings, sign in / sign out)
 *   2. Type of account (Charity / Vendor, saved on this phone)
 *   3. Signing (Xaman connection status and connect action)
 */
import { useEffect, useRef, useState, type ComponentRef } from 'react';
import { AccessibilityInfo, Image, Modal, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { LOGO_MARK_SOURCE as logo } from '../assets/logoMark.ts';
import type { CompanionRole } from '../security/scopeGuard.ts';
import { Button, FOOTER_LINE, MenuContext, short, useLabelWidths } from './kit.tsx';
import { theme } from './theme.ts';

export interface SidebarProps {
  open: boolean;
  onClose: () => void;
  signedIn: boolean;
  contact: string | null;
  accountId: string | null;
  role: CompanionRole;
  signingAddress: string | null;
  onSelectRole: (role: CompanionRole) => void;
  onOpenWorkspace: () => void;
  onOpenSignIn: () => void;
  onOpenSettings: () => void;
  onOpenSigning: () => void;
  onOpenNeeds: () => void;
  onOpenEarnings: () => void;
  onOpenRecords: () => void;
  onOpenGifts: () => void;
  onSignOut: () => void;
  /** Another app in the same family (VeriPro) supplies its own destinations and lockup. Companion passes none. */
  brandName?: string;
  brandSubtitle?: string;
  links?: readonly { label: string; current?: boolean; onPress: () => void }[];
}

export function Sidebar({
  open,
  onClose,
  signedIn,
  contact,
  accountId,
  role,
  signingAddress,
  onSelectRole,
  onOpenWorkspace,
  onOpenSignIn,
  onOpenSettings,
  onOpenSigning,
  onOpenNeeds,
  onOpenEarnings,
  onOpenRecords,
  onOpenGifts,
  onSignOut,
  brandName = 'VeriChar',
  brandSubtitle = 'Companion',
  links,
}: SidebarProps) {
  const insets = useSafeAreaInsets();
  const closeRef = useRef<ComponentRef<typeof Pressable>>(null);
  const focusedRef = useRef(false);
  const focusDrawer = () => {
    if (!open || focusedRef.current || !closeRef.current) return;
    focusedRef.current = true;
    AccessibilityInfo.sendAccessibilityEvent(closeRef.current, 'focus');
  };
  useEffect(() => {
    if (!open) { focusedRef.current = false; return; }
    const timer = setTimeout(focusDrawer, 100);
    return () => clearTimeout(timer);
    // Only when the drawer opens or closes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);
  const [roleWidth, setRoleWidth] = useState(0);
  const roles = useLabelWidths(['Charity', 'Vendor', 'Donor'], st.roleText, true);
  const widestRole = Math.max(roles.widthOf('Charity'), roles.widthOf('Vendor'), roles.widthOf('Donor'));
  // Equal segments; stack the whole selector when a label would not fit.
  const stackRoles = roleWidth > 0 && widestRole + 10 > (roleWidth - 14) / 3;
  const accountLabel = contact || (accountId ? 'Account ' + short(accountId) : 'VeriChar account');
  const workspaceLabel = role === 'charity' ? 'Deliveries' : role === 'vendor' ? 'Orders' : 'Needs';

  return (
    <Modal visible={open} transparent animationType="fade" onRequestClose={onClose} onShow={focusDrawer} statusBarTranslucent>
      <View style={st.backdropWrap}>
        <Pressable style={st.backdrop} onPress={onClose} accessibilityLabel="Close menu" accessibilityRole="button" accessible={false} accessibilityElementsHidden importantForAccessibility="no" />
        <View accessibilityViewIsModal onAccessibilityEscape={onClose} style={[st.panel, { paddingTop: Math.max(insets.top, 16) + 8, paddingBottom: Math.max(insets.bottom, 16) + 8 }]}>
          <View style={st.top}>
            <View style={st.brand}>
              <Image source={logo} style={st.logo} resizeMode="contain" />
              <View style={st.brandText}>
                <Text style={st.brandName} numberOfLines={1} maxFontSizeMultiplier={1.15}>{brandName}</Text>
                <Text style={st.brandSmall} numberOfLines={1} maxFontSizeMultiplier={1.15}>{brandSubtitle}</Text>
              </View>
            </View>
            <Pressable
              ref={closeRef}
              onPress={onClose}
              accessibilityRole="button"
              accessibilityLabel="Close menu"
              style={({ pressed }) => [st.closeBtn, pressed && st.pressed]}
            >
              <Text style={st.closeText}>✕</Text>
            </Pressable>
          </View>

          <MenuContext.Provider value={true}>
          <ScrollView style={st.scroll} contentContainerStyle={st.sections} showsVerticalScrollIndicator={false}>
            {links ? (
              <View style={st.actions}>
                {links.map((link) => (
                  <Button key={link.label} label={link.label} kind={link.current ? 'primary' : 'ghost'} onPress={() => { onClose(); link.onPress(); }} />
                ))}
              </View>
            ) : <>
            {signedIn ? (
              <View style={st.actions}>
                <Button label={workspaceLabel} onPress={() => { onClose(); onOpenWorkspace(); }} />
                {role === 'charity' ? (
                  <>
                    <Button label="Items needed" kind="ghost" onPress={() => { onClose(); onOpenNeeds(); }} />
                    <Button label="Received gifts & deliveries" kind="ghost" onPress={() => { onClose(); onOpenRecords(); }} />
                  </>
                ) : role === 'vendor' ? (
                  <Button label="Completed orders & earnings" kind="ghost" onPress={() => { onClose(); onOpenEarnings(); }} />
                ) : (
                  <Button label="My gifts" kind="ghost" onPress={() => { onClose(); onOpenGifts(); }} />
                )}
              </View>
            ) : null}

            <View style={st.section}>
              <Text style={st.sectionLabel}>Account</Text>
              <Text style={st.value}>{signedIn ? accountLabel : 'Not signed in'}</Text>
              <Text style={st.sub}>{signedIn ? 'Remembered on this phone. Testnet only.' : 'Sign in once with your VeriChar info.'}</Text>
              {signedIn ? (
                <View style={st.actions}>
                  <Button label="Account & security" kind="ghost" onPress={() => { onClose(); onOpenSettings(); }} />
                  <Button label="Sign out" kind="danger" onPress={() => { onClose(); onSignOut(); }} />
                </View>
              ) : (
                <Button label="Sign in" onPress={() => { onClose(); onOpenSignIn(); }} />
              )}
            </View>

            <View style={st.section}>
              <Text style={st.sectionLabel}>Type of account</Text>
              <Text style={st.sub}>
                {role === 'charity' ? 'Charity — confirm deliveries' : role === 'vendor' ? 'Vendor — send proof of delivery' : 'Donor — give to a verified need'}
              </Text>
              <View style={[st.roleRow, stackRoles && st.roleRowStacked]} onLayout={(ev) => setRoleWidth(ev.nativeEvent.layout.width)}>
                {roles.measurement}
                {(['charity', 'vendor', 'donor'] as const).map((r) => {
                  const active = role === r;
                  return (
                    <Pressable
                      key={r}
                      onPress={() => onSelectRole(r)}
                      accessibilityRole="button"
                      accessibilityState={{ selected: active }}
                      accessibilityLabel={r === 'charity' ? 'Charity account' : r === 'vendor' ? 'Vendor account' : 'Donor account'}
                      style={({ pressed }) => [st.rolePill, stackRoles && st.rolePillStacked, active && st.rolePillOn, pressed && st.pressed]}
                    >
                      <Text style={[st.roleText, active && st.roleTextOn]}>{r === 'charity' ? 'Charity' : r === 'vendor' ? 'Vendor' : 'Donor'}</Text>
                    </Pressable>
                  );
                })}
              </View>
            </View>

            <View style={st.section}>
              <Text style={st.sectionLabel}>Signing</Text>
              {signingAddress ? (
                <>
                  <Text style={st.ok}>✓ Approval account connected</Text>
                  <Text style={st.sub}>Your approval details are saved on your VeriChar account.</Text>
                </>
              ) : (
                <>
                  <Text style={st.value}>Not connected yet</Text>
                  <Text style={st.sub}>You only need Xaman to approve a delivery or send proof.</Text>
                </>
              )}
              {signedIn && !signingAddress && role === 'vendor' ? (
                <Button label="Set up payments" kind="ghost" onPress={() => { onClose(); onOpenSigning(); }} />
              ) : null}
            </View>
            </>}
          </ScrollView>
          </MenuContext.Provider>

          <View style={st.foot}>
            <Text style={st.footText}>{FOOTER_LINE}</Text>
          </View>
        </View>
      </View>
    </Modal>
  );
}

const st = StyleSheet.create({
  backdropWrap: { flex: 1, flexDirection: 'row' },
  backdrop: { position: 'absolute', top: 0, right: 0, bottom: 0, left: 0, backgroundColor: 'rgba(4, 10, 20, 0.68)' },
  panel: { width: '86%', maxWidth: 336, backgroundColor: '#050d1a', backgroundImage: 'linear-gradient(180deg,#050d1a,#040b16)', borderRightWidth: 1.5, borderColor: 'rgba(25,195,125,.55)', paddingHorizontal: 20, justifyContent: 'space-between' },
  top: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', paddingBottom: 14, borderBottomWidth: 1, borderColor: theme.line },
  brand: { flexDirection: 'row', alignItems: 'center', gap: 8, flex: 1, minWidth: 0 },
  logo: { width: 26, height: 22, flexShrink: 0 },
  brandText: { flex: 1, minWidth: 0, paddingRight: 4 },
  brandName: { color: theme.ink, fontFamily: theme.font.heading, fontSize: 18, lineHeight: 22, includeFontPadding: false, paddingRight: 4 },
  brandSmall: { color: theme.champ, fontFamily: theme.font.medium, fontSize: 12, lineHeight: 16, letterSpacing: 1.3, textTransform: 'uppercase', includeFontPadding: false, paddingRight: 4 },
  closeBtn: { width: theme.minTarget, height: theme.minTarget, borderRadius: theme.radius.field, alignItems: 'center', justifyContent: 'center' },
  closeText: { color: theme.ink, fontSize: 16, fontFamily: theme.font.semibold },
  scroll: { flex: 1 },
  sections: { paddingVertical: 16, gap: 20 },
  section: { borderTopWidth: 1, borderColor: theme.line2, paddingTop: 20, gap: 8 },
  sectionLabel: { color: theme.champ, fontFamily: theme.font.semibold, fontSize: 12, lineHeight: 18, letterSpacing: 1.1, textTransform: 'uppercase', paddingBottom: 2 },
  value: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 16, lineHeight: 22 },
  sub: { color: theme.soft, fontFamily: theme.font.body, fontSize: 14, lineHeight: 20 },
  ok: { color: theme.em, fontFamily: theme.font.semibold, fontSize: 14 },
  mono: { color: theme.soft, fontFamily: theme.font.mono, fontSize: 14 },
  actions: { gap: 2, marginTop: 4 },
  roleRow: { flexDirection: 'row', gap: 4, marginTop: 4, padding: 3, borderRadius: 10, backgroundColor: theme.panel },
  roleRowStacked: { flexDirection: 'column' },
  rolePill: { flex: 1, minWidth: 0, minHeight: theme.minTarget, borderRadius: 8, alignItems: 'center', justifyContent: 'center', paddingHorizontal: 4, paddingVertical: 8 },
  rolePillStacked: { flex: 0, width: '100%' },
  rolePillOn: { backgroundColor: '#164238' },
  roleText: { color: theme.soft, fontFamily: theme.font.semibold, fontSize: 14, textAlign: 'center' },
  roleTextOn: { color: '#7fe7b6' },
  foot: { paddingTop: 12, borderTopWidth: 1, borderColor: theme.line },
  footText: { color: theme.soft, fontFamily: theme.font.body, fontSize: 14, lineHeight: 20 },
  pressed: { opacity: 0.8 },
});
