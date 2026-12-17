/**
 * Shared building blocks, styled like the web hubs: brand header (logo-mark + "VeriChar" in Instrument Sans +
 * gold small caps role line, as .brand in charity.html), one centered card per step (max 480 pt), a sticky
 * bottom action bar, gold primary button, outlined pill buttons. Every control is >= 44 x 44 pt.
 */
import type { ReactNode } from 'react';
import { ActivityIndicator, Image, Pressable, StyleSheet, Text, TextInput, View, type TextInputProps } from 'react-native';
import { theme } from './theme.ts';
import { TestnetBanner } from './TestnetBanner.tsx';

import { LOGO_MARK_SOURCE as logo } from '../assets/logoMark.ts';

export function Header({ subtitle }: { subtitle: string }) {
  return (
    <View style={s.header}>
      <View style={s.brand} accessible accessibilityRole="header" accessibilityLabel={'VeriChar ' + subtitle}>
        <Image source={logo} style={s.logo} resizeMode="contain" />
        <View>
          <Text style={s.brandName}>VeriChar</Text>
          <Text style={s.brandSmall}>{subtitle}</Text>
        </View>
      </View>
      <TestnetBanner />
    </View>
  );
}

/** One task per card. Content must fit 360 x 640 without scrolling; only lists scroll inside their own region. */
export function Workspace({ subtitle, children, footer }: { subtitle: string; children: ReactNode; footer?: ReactNode }) {
  return (
    <View style={s.root}>
      <Header subtitle={subtitle} />
      <View style={s.center}>
        <View style={s.card}>{children}</View>
      </View>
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
  header: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', paddingHorizontal: theme.space.side, paddingVertical: 10, borderBottomWidth: 1, borderColor: theme.line },
  brand: { flexDirection: 'row', alignItems: 'center', gap: 10 },
  logo: { width: 30, height: 26 },
  brandName: { color: theme.ink, fontFamily: theme.font.heading, fontSize: 20, letterSpacing: 0.4 },
  brandSmall: { color: theme.champ, fontFamily: theme.font.medium, fontSize: 10.5, letterSpacing: 2.3, textTransform: 'uppercase' },
  center: { flex: 1, alignItems: 'center', justifyContent: 'center', paddingHorizontal: theme.space.side },
  card: { width: '100%', maxWidth: theme.maxWidth, maxHeight: '100%', backgroundColor: theme.panel, borderColor: theme.line2, borderWidth: 1, borderRadius: theme.radius.card, padding: 18, gap: theme.space.gap },
  bar: { paddingHorizontal: theme.space.side, paddingVertical: 10, borderTopWidth: 1, borderColor: theme.line, backgroundColor: theme.bg2, alignItems: 'center', gap: 8 },
  title: { color: theme.ink, fontFamily: theme.font.heading, fontSize: 22, lineHeight: 26 },
  body: { color: theme.soft, fontFamily: theme.font.body, fontSize: 15, lineHeight: 22 },
  muted: { color: theme.muted, fontSize: 13.5 },
  note: { fontFamily: theme.font.medium, fontSize: 13.5, lineHeight: 20 },
  btn: { minHeight: theme.minTarget, minWidth: theme.minTarget, width: '100%', maxWidth: theme.maxWidth, borderRadius: theme.radius.field, alignItems: 'center', justifyContent: 'center', paddingHorizontal: 16 },
  btnPrimary: { backgroundColor: theme.btn },
  btnGhost: { borderWidth: 1, borderColor: theme.pillBorder },
  btnText: { fontFamily: theme.font.semibold, fontSize: 15 },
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
