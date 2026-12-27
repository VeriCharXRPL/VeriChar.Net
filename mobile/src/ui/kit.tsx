/**
 * Shared building blocks, styled like the web hubs: brand header (optional menu button + logo-mark + "VeriChar"
 * in Instrument Sans + small caps role line, as .brand in charity.html), one centered card per step (max 480 pt),
 * a sticky bottom action bar, primary button, outlined pill buttons. Every control is >= 44 x 44 pt.
 */
import type { ReactNode } from 'react';
import { ActivityIndicator, Image, Pressable, ScrollView, StyleSheet, Text, TextInput, View, type TextInputProps } from 'react-native';
import { theme } from './theme.ts';
import { TestnetBanner } from './TestnetBanner.tsx';

import { LOGO_MARK_SOURCE as logo } from '../assets/logoMark.ts';

export function Header({ subtitle, onMenu }: { subtitle: string; onMenu?: () => void }) {
  return (
    <View style={s.header}>
      <View style={s.left}>
        {onMenu ? (
          <Pressable
            onPress={onMenu}
            accessibilityRole="button"
            accessibilityLabel="Open menu"
            hitSlop={4}
            style={({ pressed }) => [s.menuBtn, pressed && s.pressed]}
          >
            <View style={s.menuLine} />
            <View style={s.menuLine} />
            <View style={s.menuLine} />
          </Pressable>
        ) : null}
        <View style={s.brand} accessible accessibilityRole="header" accessibilityLabel={'VeriChar ' + subtitle}>
          <Image source={logo} style={s.logo} resizeMode="contain" />
          <View style={s.brandText}>
            <Text style={s.brandName} numberOfLines={1} maxFontSizeMultiplier={1.15}>VeriChar</Text>
            <Text style={s.brandSmall} numberOfLines={1} maxFontSizeMultiplier={1.15}>{subtitle}</Text>
          </View>
        </View>
      </View>
      <TestnetBanner />
    </View>
  );
}

/** One task per card. Content fits 360 x 640 cleanly and scrolls gracefully on smaller viewports or when keyboard opens. */
export function Workspace({ subtitle, children, footer, onMenu }: { subtitle: string; children: ReactNode; footer?: ReactNode; onMenu?: () => void }) {
  return (
    <View style={s.root}>
      <Header subtitle={subtitle} onMenu={onMenu} />
      <ScrollView
        style={s.scroll}
        contentContainerStyle={s.center}
        keyboardShouldPersistTaps="handled"
        showsVerticalScrollIndicator={false}
      >
        <View style={s.card}>{children}</View>
      </ScrollView>
      {footer ? <View style={s.bar}>{footer}</View> : null}
    </View>
  );
}

export const Title = ({ children }: { children: ReactNode }) => <Text style={s.title} accessibilityRole="header">{children}</Text>;
export const Body = ({ children, muted }: { children: ReactNode; muted?: boolean }) => <Text style={[s.body, muted && s.muted]}>{children}</Text>;
export const Note = ({ kind = 'info', children }: { kind?: 'ok' | 'warn' | 'err' | 'info'; children: ReactNode }) => (
  <Text accessibilityLiveRegion="polite" style={[s.note, { color: kind === 'ok' ? theme.em : kind === 'warn' ? theme.amber : kind === 'err' ? theme.rose : theme.cy }]}>
    {kind === 'ok' ? '✓ ' : kind === 'err' ? '! ' : kind === 'warn' ? '• ' : ''}{children}
  </Text>
);

export function Button({ label, onPress, kind = 'primary', disabled, busy, hint }: { label: string; onPress: () => void; kind?: 'primary' | 'ghost' | 'danger'; disabled?: boolean; busy?: boolean; hint?: string }) {
  const off = disabled || busy;
  return (
    <Pressable
      onPress={off ? undefined : onPress}
      accessibilityRole="button" accessibilityLabel={label} accessibilityHint={hint} accessibilityState={{ disabled: !!off, busy: !!busy }}
      style={({ pressed }) => [s.btn, kind === 'primary' ? s.btnPrimary : s.btnGhost, kind === 'danger' && { borderColor: theme.rose }, off && s.off, pressed && !off && s.pressed]}
    >
      {busy ? <ActivityIndicator color={kind === 'primary' ? theme.btnInk : theme.champ} /> : (
        <Text style={[s.btnText, kind === 'primary' ? { color: theme.btnInk } : { color: kind === 'danger' ? theme.rose : theme.ink }]}>{label}</Text>
      )}
    </Pressable>
  );
}

export function Field(props: TextInputProps & { label: string }) {
  const { label, ...rest } = props;
  return (
    <View style={s.fieldWrap}>
      <Text style={s.label}>{label}</Text>
      <TextInput placeholderTextColor={theme.muted} accessibilityLabel={label} style={s.field} {...rest} />
    </View>
  );
}

export function Check({ label, value, onChange }: { label: string; value: boolean; onChange: (v: boolean) => void }) {
  return (
    <Pressable onPress={() => onChange(!value)} accessibilityRole="checkbox" accessibilityState={{ checked: value }} accessibilityLabel={label} style={s.check}>
      <View style={[s.box, value && s.boxOn]}>{value ? <Text style={s.tick}>✓</Text> : null}</View>
      <Text style={s.checkText}>{label}</Text>
    </Pressable>
  );
}

/** Stepper dots ("Step 2 of 3"); state is text + shape, never color alone. */
export function Steps({ labels, at }: { labels: readonly string[]; at: number }) {
  return (
    <View style={s.steps} accessibilityLabel={`Step ${at + 1} of ${labels.length}: ${labels[at]}`}>
      {labels.map((l, i) => (
        <Text key={l} style={[s.step, i === at && s.stepOn]}>{i < at ? '✓ ' : ''}{l}</Text>
      ))}
    </View>
  );
}

export const Row = ({ children }: { children: ReactNode }) => <View style={s.row}>{children}</View>;
export const short = (hex: string) => (hex.length > 12 ? hex.slice(0, 4) + '…' + hex.slice(-2) : hex);
export const FOOTER_LINE = 'VeriChar never holds your money or keys. 0% VeriChar fee.';

export const s = StyleSheet.create({
  root: { flex: 1, backgroundColor: theme.bg },
  header: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', gap: 10, paddingHorizontal: 14, paddingVertical: 12, borderBottomWidth: 1, borderColor: theme.line },
  left: { flexDirection: 'row', alignItems: 'center', gap: 8, flex: 1, minWidth: 0 },
  menuBtn: { width: theme.minTarget, height: theme.minTarget, borderRadius: theme.radius.field, borderWidth: 1, borderColor: theme.line2, backgroundColor: theme.panel, alignItems: 'center', justifyContent: 'center', gap: 4, flexShrink: 0 },
  menuLine: { width: 16, height: 2, borderRadius: 1, backgroundColor: theme.ink },
  brand: { flexDirection: 'row', alignItems: 'center', gap: 8, flex: 1, minWidth: 0 },
  logo: { width: 26, height: 22, flexShrink: 0 },
  brandText: { flex: 1, minWidth: 0, paddingRight: 4 },
  brandName: { color: theme.ink, fontFamily: theme.font.heading, fontSize: 19, lineHeight: 23, letterSpacing: 0.2, includeFontPadding: false, paddingRight: 4 },
  brandSmall: { color: theme.champ, fontFamily: theme.font.medium, fontSize: 10, lineHeight: 14, letterSpacing: 1.3, textTransform: 'uppercase', includeFontPadding: false, paddingRight: 4 },
  scroll: { flex: 1 },
  center: { flexGrow: 1, alignItems: 'center', justifyContent: 'center', paddingHorizontal: theme.space.side, paddingVertical: 16 },
  card: { width: '100%', maxWidth: theme.maxWidth, backgroundColor: theme.panel, borderColor: theme.line2, borderWidth: 1, borderRadius: theme.radius.card, padding: 18, gap: theme.space.gap },
  bar: { paddingHorizontal: theme.space.side, paddingVertical: 12, borderTopWidth: 1, borderColor: theme.line, backgroundColor: theme.bg2, alignItems: 'center', gap: 8 },
  title: { color: theme.ink, fontFamily: theme.font.heading, fontSize: 22, lineHeight: 26 },
  body: { color: theme.soft, fontFamily: theme.font.body, fontSize: 15, lineHeight: 22 },
  muted: { color: theme.muted, fontSize: 13.5 },
  note: { fontFamily: theme.font.medium, fontSize: 13.5, lineHeight: 20 },
  btn: { minHeight: theme.minTarget, minWidth: theme.minTarget, width: '100%', maxWidth: theme.maxWidth, borderRadius: theme.radius.field, alignItems: 'center', justifyContent: 'center', paddingHorizontal: 16, paddingVertical: 10 },
  btnPrimary: { backgroundColor: theme.btn },
  btnGhost: { borderWidth: 1, borderColor: theme.pillBorder },
  btnText: { fontFamily: theme.font.semibold, fontSize: 15, textAlign: 'center' },
  off: { opacity: 0.45 }, pressed: { opacity: 0.85 },
  fieldWrap: { gap: 6 },
  label: { color: theme.muted, fontFamily: theme.font.medium, fontSize: 12.5 },
  field: { minHeight: theme.minTarget, borderWidth: 1, borderColor: theme.line2, borderRadius: theme.radius.field, backgroundColor: theme.panel2, color: theme.ink, paddingHorizontal: 12, fontFamily: theme.font.body, fontSize: 16 },
  check: { flexDirection: 'row', alignItems: 'center', gap: 10, minHeight: theme.minTarget },
  box: { width: 24, height: 24, borderRadius: 6, borderWidth: 1.5, borderColor: theme.champ, alignItems: 'center', justifyContent: 'center' },
  boxOn: { backgroundColor: theme.champ },
  tick: { color: theme.btnInk, fontWeight: '700' },
  checkText: { color: theme.soft, fontFamily: theme.font.body, fontSize: 14, flex: 1 },
  steps: { flexDirection: 'row', gap: 10, flexWrap: 'wrap' },
  step: { color: theme.muted, fontFamily: theme.font.medium, fontSize: 12.5 },
  stepOn: { color: theme.champ, textDecorationLine: 'underline' },
  row: { flexDirection: 'row', gap: 8, alignItems: 'center', flexWrap: 'wrap' },
});
