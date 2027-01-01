/**
 * Shared building blocks, styled like the web hubs: brand header (optional menu button + logo-mark + "VeriChar"
 * in Instrument Sans + small caps role line, as .brand in charity.html), one centered card per step (max 480 pt),
 * a sticky bottom action bar, primary button, outlined pill buttons. Every control is >= 44 x 44 pt.
 */
import { Children, cloneElement, createContext, useContext, useState, type ComponentRef, type ReactElement, type ReactNode, type RefObject } from 'react';
import { ActivityIndicator, Image, Pressable, ScrollView, StyleSheet, Text, TextInput, useWindowDimensions, View, type StyleProp, type TextInputProps, type TextStyle, type ViewStyle } from 'react-native';
import { entryTheme as t, theme } from './theme.ts';
import { TestnetBanner } from './TestnetBanner.tsx';

import { LOGO_HERO_SOURCE as heroLogo, LOGO_MARK_SOURCE as logo } from '../assets/logoMark.ts';

export function Header({ subtitle, onMenu, brandName = 'VeriChar' }: { subtitle: string; onMenu?: () => void; brandName?: string }) {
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
        <View style={s.brand} accessible accessibilityRole="header" accessibilityLabel={brandName + ' ' + subtitle}>
          <Image source={logo} style={s.logo} resizeMode="contain" />
          <View style={s.brandText}>
            <Text style={s.brandName} numberOfLines={1} maxFontSizeMultiplier={1.15}>{brandName}</Text>
            <Text style={s.brandSmall} numberOfLines={2} maxFontSizeMultiplier={1.3}>{subtitle}</Text>
          </View>
        </View>
      </View>
      <TestnetBanner />
    </View>
  );
}

type EntryLayout = { prominent: boolean } | null;
const EntryContext = createContext<EntryLayout>(null);
const EntryFooterContext = createContext(false);
const HomeContext = createContext(false);
export const MenuContext = createContext(false);

function EntryWorkspace({ subtitle, children, footer, onMenu, prominent, brandName = 'VeriChar', scroll = true }: { subtitle: string; children: ReactNode; footer?: ReactNode; onMenu?: () => void; prominent: boolean; brandName?: string; scroll?: boolean }) {
  const { fontScale, height } = useWindowDimensions();
  const large = prominent && fontScale < 1.3 && height >= 700;
  return (
    <EntryContext.Provider value={{ prominent }}>
      <View style={e.root}>
        <View style={e.top}>
          <View style={e.topInner}>
            {onMenu ? (
              <Pressable onPress={onMenu} accessibilityRole="button" accessibilityLabel="Open menu" hitSlop={4}
                style={({ pressed }) => [e.menu, pressed && s.pressed]}>
                <View style={s.menuLine} />
                <View style={s.menuLine} />
                <View style={s.menuLine} />
              </Pressable>
            ) : <View style={e.menuSpace} />}
            <TestnetBanner quiet />
          </View>
        </View>
        {scroll ? (
        <ScrollView style={s.scroll} contentContainerStyle={[e.scroll, e.scrollStart]} keyboardShouldPersistTaps="handled"
          automaticallyAdjustKeyboardInsets showsVerticalScrollIndicator={false}>
          {/* Center the entry content only while it fits. If it is taller than the screen, keep the top
              (the logo) at the scroll origin so Android cannot clip it above an unreachable offset. */}
          <View style={[e.content, e.contentCenter]}>
            <View style={[e.brand, !large && e.brandCompact]} accessible accessibilityRole="header" accessibilityLabel={brandName + ' ' + subtitle}>
              <View style={[e.logoBox, large ? e.logo : e.logoCompact]}>
                <Image source={heroLogo} style={large ? e.logoImage : e.logoImageCompact} resizeMode="contain" />
              </View>
              <View style={[e.brandText, !large && e.brandTextCompact]}>
                <Text style={[e.brandName, !large && e.brandNameCompact]}>{brandName}</Text>
                <Text style={[e.subtitle, !large && e.alignLeft]}>{subtitle}</Text>
              </View>
            </View>
            {children}
          </View>
        </ScrollView>
        ) : <View style={s.scroll}>{children}</View>}
        {footer ? <View style={e.footer}><View style={e.footerInner}><EntryFooterContext.Provider value={true}>{footer}</EntryFooterContext.Provider></View></View> : null}
      </View>
    </EntryContext.Provider>
  );
}

/** One task per card. Content fits 360 x 640 cleanly and scrolls gracefully on smaller viewports or when keyboard opens. */
export function Workspace({ subtitle, children, footer, onMenu, entry, prominent = true, home = false, plain = false, brandName, scroll = true, scrollRef }: { subtitle: string; children: ReactNode; footer?: ReactNode; onMenu?: () => void; entry?: boolean; prominent?: boolean; home?: boolean; plain?: boolean; brandName?: string; scroll?: boolean; scrollRef?: RefObject<ComponentRef<typeof ScrollView> | null> }) {
  if (entry) return <EntryWorkspace subtitle={subtitle} footer={footer} onMenu={onMenu} prominent={prominent} brandName={brandName} scroll={scroll}>{children}</EntryWorkspace>;
  return (
    <HomeContext.Provider value={home}>
      <View style={[s.root, home && h.root]}>
        <Header subtitle={subtitle} onMenu={onMenu} brandName={brandName} />
        <ScrollView
          ref={scrollRef}
          style={s.scroll}
          contentContainerStyle={home ? [s.center, h.center] : s.center}
          keyboardShouldPersistTaps="handled"
          showsVerticalScrollIndicator={false}
        >
          <View style={home ? h.content : plain ? s.plain : s.card}>{children}</View>
        </ScrollView>
        {footer ? <View style={s.bar}>{footer}</View> : null}
      </View>
    </HomeContext.Provider>
  );
}

export const Title = ({ children }: { children: ReactNode }) => {
  const entry = useContext(EntryContext);
  const home = useContext(HomeContext);
  const { width } = useWindowDimensions();
  return <Text style={[s.title, entry && e.title, entry && width <= 360 && e.titleNarrow, home && h.title, home && width <= 360 && h.titleNarrow]} accessibilityRole="header">{children}</Text>;
};
export const Body = ({ children, muted }: { children: ReactNode; muted?: boolean }) => {
  const entry = useContext(EntryContext);
  const home = useContext(HomeContext);
  const footer = useContext(EntryFooterContext);
  return <Text style={[s.body, muted && s.muted, entry && e.body, home && muted && h.muted, entry && muted && e.muted, entry && footer && muted && e.footerText]}>{children}</Text>;
};
export const Note = ({ kind = 'info', children }: { kind?: 'ok' | 'warn' | 'err' | 'info'; children: ReactNode }) => {
  const entry = useContext(EntryContext);
  return (
  <Text accessibilityLiveRegion="polite" style={[s.note, entry && e.note, { color: kind === 'ok' ? theme.em : kind === 'warn' ? theme.amber : kind === 'err' ? theme.rose : theme.cy }]}>
    {kind === 'ok' ? '✓ ' : kind === 'err' ? '! ' : kind === 'warn' ? '• ' : ''}{children}
  </Text>
  );
};

export function Button({ label, onPress, kind = 'primary', disabled, busy, hint, subtle = false }: { label: string; onPress: () => void; kind?: 'primary' | 'ghost' | 'danger'; disabled?: boolean; busy?: boolean; hint?: string; subtle?: boolean }) {
  const off = disabled || busy;
  const entry = useContext(EntryContext);
  const home = useContext(HomeContext);
  const menu = useContext(MenuContext);
  return (
    <Pressable
      onPress={off ? undefined : onPress}
      accessibilityRole="button" accessibilityLabel={label} accessibilityHint={hint} accessibilityState={{ disabled: !!off, busy: !!busy }}
      style={({ pressed }) => menu ? [
        s.btn, h.menuButton, kind === 'primary' && h.menuCurrent, pressed && s.pressed,
      ] : entry ? [
        s.btn, e.btn,
        kind === 'primary' ? (off && !busy ? e.btnDisabled : e.btnPrimary) : [e.btnGhost, subtle && e.btnSubtle],
        kind === 'danger' && { borderColor: theme.rose },
        off && kind !== 'primary' && s.off,
        pressed && !off && (kind === 'primary' ? e.btnPrimaryPressed : s.pressed),
      ] : [s.btn, kind === 'primary' ? s.btnPrimary : s.btnGhost, home && kind === 'primary' && h.primary, home && kind === 'ghost' && h.secondary, kind === 'danger' && { borderColor: theme.rose }, off && s.off, pressed && !off && (kind === 'primary' ? s.btnPrimaryPressed : s.pressed)]}
    >
      {busy ? <ActivityIndicator color={kind === 'primary' ? (entry ? t.white : theme.btnInk) : (entry ? t.green : theme.champ)} /> : (
        <Text style={[s.btnText, kind === 'primary' ? { color: theme.btnInk } : { color: kind === 'danger' ? theme.rose : theme.ink },
          menu && h.menuText, menu && kind === 'primary' && { color: h.menuCurrentText.color }, menu && kind === 'danger' && { color: theme.rose },
          entry && e.btnText,
          entry && (kind === 'primary' ? { color: off && !busy ? t.muted : t.white } : { color: kind === 'danger' ? theme.rose : t.soft })]}>{label}</Text>
      )}
    </Pressable>
  );
}

export function Field(props: TextInputProps & { label: string; wrapPlaceholder?: boolean; inputRef?: RefObject<ComponentRef<typeof TextInput> | null>; error?: string | null }) {
  const { label, onFocus, onBlur, wrapPlaceholder = false, inputRef, error, ...rest } = props;
  const entry = useContext(EntryContext);
  const [focused, setFocused] = useState(false);
  const [placeholderHeight, setPlaceholderHeight] = useState(0);
  const input = (
    <TextInput ref={inputRef} placeholderTextColor={entry ? t.muted : theme.muted} accessibilityLabel={label}
      style={[
        s.field, entry && e.field, entry && focused && e.fieldFocused,
        error ? { borderColor: theme.rose } : null,
        wrapPlaceholder && { paddingVertical: 12, minHeight: Math.max(entry ? 56 : theme.minTarget, placeholderHeight + 26) },
      ]}
      onFocus={(ev) => { setFocused(true); onFocus?.(ev); }}
      onBlur={(ev) => { setFocused(false); onBlur?.(ev); }} {...rest}
      {...(wrapPlaceholder ? { placeholder: undefined, accessibilityHint: rest.accessibilityHint ?? rest.placeholder } : {})} />
  );
  return (
    <View style={[s.fieldWrap, entry && e.fieldWrap]}>
      <Text style={[s.label, entry && e.label]}>{label}</Text>
      {wrapPlaceholder ? (
        <View style={{ justifyContent: 'center' }}>
          {input}
          <View pointerEvents="none" accessibilityElementsHidden importantForAccessibility="no-hide-descendants" aria-hidden
            style={{ position: 'absolute', left: entry ? 17 : 13, right: entry ? 17 : 13, top: 0, bottom: 0, justifyContent: 'center' }}>
            <Text onLayout={(ev) => setPlaceholderHeight(Math.ceil(ev.nativeEvent.layout.height))}
              style={{ fontFamily: theme.font.body, fontSize: 16, lineHeight: 22, color: entry ? t.muted : theme.muted, opacity: rest.value ? 0 : 1 }}>
              {rest.placeholder}
            </Text>
          </View>
        </View>
      ) : input}
      {error ? <Note kind="err">{error}</Note> : null}
    </View>
  );
}

export function Check({ label, value, onChange }: { label: string; value: boolean; onChange: (v: boolean) => void }) {
  const entry = useContext(EntryContext);
  return (
    <Pressable onPress={() => onChange(!value)} accessibilityRole="checkbox" accessibilityState={{ checked: value }} accessibilityLabel={label} style={[s.check, entry && e.check]}>
      <View style={[s.box, value && s.boxOn, entry && e.box, entry && value && e.boxOn]}>{value ? <Text style={s.tick}>✓</Text> : null}</View>
      <Text style={[s.checkText, entry && e.checkText]}>{label}</Text>
    </Pressable>
  );
}

/** Stepper dots ("Step 2 of 3"); state is text + shape, never color alone. */
export function Steps({ labels, at }: { labels: readonly string[]; at: number }) {
  const entry = useContext(EntryContext);
  if (entry) {
    return (
      <View style={e.steps} accessible accessibilityLabel={'Step ' + (at + 1) + ' of ' + labels.length + ': ' + labels[at]}>
        {labels.map((l, i) => (
          <View key={l} style={e.stepItem}>
            <View style={[e.stepLine, i <= at && e.stepLineOn]} />
            <Text style={[e.step, i === at && e.stepOn]}>{i < at ? '✓ ' : ''}{l}</Text>
          </View>
        ))}
      </View>
    );
  }
  return (
    <View style={s.steps} accessibilityLabel={`Step ${at + 1} of ${labels.length}: ${labels[at]}`}>
      {labels.map((l, i) => (
        <Text key={l} style={[s.step, i === at && s.stepOn]}>{i < at ? '✓ ' : ''}{l}</Text>
      ))}
    </View>
  );
}

/** Measures the actual font and system text size so controls can wrap between words. */
export function useLabelWidths(labels: readonly string[], textStyle: StyleProp<TextStyle>, whole = false) {
  const [widths, setWidths] = useState<Record<string, number>>({});
  const parts = (label: string) => whole ? [label] : label.split(/\s+/).filter(Boolean);
  const unique = Array.from(new Set(labels.flatMap(parts)));
  const measurement = unique.length ? (
    <View pointerEvents="none" accessibilityElementsHidden importantForAccessibility="no-hide-descendants" aria-hidden
      style={measure.clip}>
      <View style={measure.inner}>
        {unique.map((part) => (
          <Text key={part} style={[textStyle, measure.text]} onLayout={(ev) => {
            const width = ev.nativeEvent.layout.width;
            setWidths((old) => old[part] === width ? old : { ...old, [part]: width });
          }}>{part}</Text>
        ))}
      </View>
    </View>
  ) : null;
  const widthOf = (label: string) => Math.max(0, ...parts(label).map((part) => widths[part] ?? 0));
  return { widthOf, measurement };
}

const measure = StyleSheet.create({
  clip: { position: 'absolute', top: 0, left: 0, right: 0, height: 0, overflow: 'hidden', opacity: 0 },
  inner: { position: 'absolute', top: 0, left: 0, width: 2000, flexDirection: 'column', alignItems: 'flex-start' },
  text: { flexShrink: 0 },
});

function fittingColumns(width: number, preferred: number, required: number, gap: number): number {
  if (width <= 0 || required <= 0) return preferred;
  for (let n = preferred; n > 1; n--) {
    if ((width - gap * (n - 1)) / n >= required) return n;
  }
  return 1;
}

function gridCell(width: number, columns: number, gap: number): ViewStyle {
  return { flexGrow: 1, flexShrink: 1, flexBasis: columns === 1 ? '100%' : Math.floor((width - gap * (columns - 1)) / columns), minWidth: 0, maxWidth: '100%' };
}

type RowElementProps = { children?: ReactNode; style?: StyleProp<ViewStyle>; label?: string; columns?: number };

export function Row({ children }: { children: ReactNode }) {
  const entry = useContext(EntryContext);
  const { width: windowWidth } = useWindowDimensions();
  const [layoutWidth, setLayoutWidth] = useState(0);
  const items = Children.toArray(children);
  const labels: string[] = [];
  let preferred = 0;
  let adaptive = items.length > 1;
  for (const item of items) {
    if (!isValidRowElement(item) || item.type !== View) { adaptive = false; break; }
    const inner = item.props.children;
    const style = StyleSheet.flatten(item.props.style) ?? {};
    if (!isValidRowElement(inner) || inner.type !== Button || (style.flex === undefined && style.flexBasis === undefined)) {
      adaptive = false;
      break;
    }
    labels.push(inner.props.label ?? '');
    const basis = style.flexBasis;
    preferred = typeof basis === 'string' && basis.endsWith('%')
      ? Math.max(1, Math.min(items.length, Math.floor(100 / parseFloat(basis))))
      : items.length;
  }
  const { widthOf, measurement } = useLabelWidths(labels, [s.btnText, entry && e.btnText]);
  if (!adaptive) return <View style={s.row}>{children}</View>;
  const width = layoutWidth || Math.min(windowWidth - 32, theme.maxWidth) - 38;
  // Include horizontal padding and borders, plus a small allowance for pixel rounding.
  const required = Math.max(0, ...labels.map(widthOf)) + 36;
  const columns = fittingColumns(width, preferred, required, 8);
  return (
    <View style={s.row} onLayout={(ev) => setLayoutWidth(ev.nativeEvent.layout.width)}>
      {measurement}
      {columns < preferred ? items.map((item) => {
        const el = item as ReactElement<RowElementProps>;
        return cloneElement(el, { style: [el.props.style, gridCell(width, columns, 8)] });
      }) : children}
    </View>
  );
}

function isValidRowElement(node: ReactNode): node is ReactElement<RowElementProps> {
  return typeof node === 'object' && node !== null && 'props' in node && 'type' in node;
}

/** Underline tabs, as on the web hubs. */
export function FilterTabs<T extends string>({ tabs, value, onChange }: {
  tabs: readonly (readonly [T, string])[];
  value: T;
  onChange: (value: T) => void;
}) {
  const { width: windowWidth } = useWindowDimensions();
  const [layoutWidth, setLayoutWidth] = useState(0);
  const { widthOf, measurement } = useLabelWidths(tabs.map(([, label]) => label), h.tabTextActiveMeasure, true);
  const width = layoutWidth || Math.min(windowWidth, theme.maxWidth + 40) - 40;
  const gap = 4;
  const total = tabs.reduce((sum, [, label]) => sum + Math.max(theme.minTarget, widthOf(label) + 10), 0) + gap * (tabs.length - 1);
  const oneLine = total <= width;
  let columns = tabs.length;
  if (!oneLine) {
    const required = Math.max(0, ...tabs.map(([, label]) => widthOf(label))) + 10;
    columns = fittingColumns(width, tabs.length === 4 ? 2 : tabs.length - 1, required, gap);
    // Three filters look cleaner stacked than with one filter left alone.
    if (tabs.length === 3 && columns === 2) columns = 1;
  }
  return (
    <View style={h.tabs} accessibilityRole="tablist" onLayout={(ev) => setLayoutWidth(ev.nativeEvent.layout.width)}>
      {measurement}
      {tabs.map(([key, label]) => {
        const selected = value === key;
        return (
          <Pressable key={key} accessibilityRole="tab" accessibilityLabel={label} accessibilityState={{ selected }}
            onPress={() => onChange(key)}
            style={({ pressed }) => [
              h.tab,
              oneLine ? { flexGrow: 1, flexShrink: 0, flexBasis: 'auto' } : gridCell(width, Math.max(1, columns), gap),
              selected && h.tabOn,
              pressed && s.pressed,
            ]}>
            <Text style={[h.tabText, selected && h.tabTextOn]}>{label}</Text>
          </Pressable>
        );
      })}
    </View>
  );
}

export function EmptyState({ children }: { children: ReactNode }) {
  return <View style={h.empty}><Text style={h.emptyText}>{children}</Text></View>;
}

/** Equal, borderless choices for sign-in. Large accessibility text stacks the choices vertically. */
const ChoiceLayoutContext = createContext(false);
const ChoiceUnderlineContext = createContext(false);
export function Choices({ children, underline = false }: { children: ReactNode; underline?: boolean }) {
  const [width, setWidth] = useState(0);
  const items = Children.toArray(children);
  const choices = items.filter((item): item is ReactElement<RowElementProps> => isValidRowElement(item) && item.type === Choice);
  const { widthOf, measurement } = useLabelWidths(choices.map((c) => c.props.label ?? ''), [e.choiceText, { fontFamily: theme.font.semibold }]);
  const columns = choices[0]?.props.columns ?? 3;
  const required = Math.max(0, ...choices.map((c) => widthOf(c.props.label ?? ''))) + 18;
  const stacked = width > 0 && fittingColumns(width - 8, columns, required, 4) < columns;
  return (
    <ChoiceLayoutContext.Provider value={stacked}>
      <ChoiceUnderlineContext.Provider value={underline}>
        <View style={underline ? underlineChoices.group : e.choices} onLayout={(ev) => setWidth(ev.nativeEvent.layout.width)}>{measurement}{children}</View>
      </ChoiceUnderlineContext.Provider>
    </ChoiceLayoutContext.Provider>
  );
}
export function Choice({ label, selected, onPress, disabled, columns = 3 }: { label: string; selected: boolean; onPress: () => void; disabled?: boolean; columns?: number }) {
  const { fontScale } = useWindowDimensions();
  const narrow = useContext(ChoiceLayoutContext);
  const underline = useContext(ChoiceUnderlineContext);
  const stacked = fontScale >= 1.3 || narrow || (underline && columns === 1);
  return (
    <View style={[e.choiceWrap, { flexBasis: stacked ? '100%' : columns === 3 ? '30%' : '45%' }]}>
      <Pressable onPress={disabled ? undefined : onPress} accessibilityRole="button" accessibilityLabel={label}
        accessibilityState={{ selected, disabled: !!disabled }}
        style={({ pressed }) => [
          underline ? h.tab : e.choice,
          underline && (stacked && columns === 1 ? underlineChoices.listItem : underlineChoices.item),
          selected && (underline ? h.tabOn : e.choiceOn),
          disabled && s.off, pressed && !disabled && s.pressed,
        ]}>
        <Text style={underline
          ? [underlineChoices.text, columns === 1 && underlineChoices.listText, selected && h.tabTextOn]
          : [e.choiceText, selected && e.choiceTextOn]}>{label}</Text>
      </Pressable>
    </View>
  );
}

const underlineChoices = StyleSheet.create({
  group: { flexDirection: 'row', flexWrap: 'wrap', columnGap: 4, rowGap: 0, width: '100%', borderBottomWidth: 1, borderBottomColor: theme.line2 },
  item: { paddingHorizontal: 8, paddingVertical: 12 },
  listItem: { paddingHorizontal: 4, paddingVertical: 12, alignItems: 'flex-start', borderBottomColor: theme.line },
  text: { color: theme.soft, fontFamily: theme.font.medium, fontSize: 15, lineHeight: 21, textAlign: 'center' },
  listText: { textAlign: 'left' },
});

export const RecoveryCodes = ({ children }: { children: ReactNode }) => <Text style={e.codes}>{children}</Text>;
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
  brandSmall: { color: theme.champ, fontFamily: theme.font.medium, fontSize: 12, lineHeight: 16, letterSpacing: 1.3, textTransform: 'uppercase', includeFontPadding: false, paddingRight: 4 },
  scroll: { flex: 1 },
  center: { flexGrow: 1, alignItems: 'center', justifyContent: 'center', paddingHorizontal: theme.space.side, paddingVertical: 16 },
  card: { width: '100%', maxWidth: theme.maxWidth, backgroundColor: theme.panel, borderColor: theme.line2, borderWidth: 1, borderRadius: theme.radius.card, padding: 18, gap: theme.space.gap },
  plain: { width: '100%', maxWidth: theme.maxWidth, gap: theme.space.gap },
  bar: { paddingHorizontal: theme.space.side, paddingVertical: 12, borderTopWidth: 1, borderColor: theme.line, backgroundColor: theme.bg2, alignItems: 'center', gap: 8 },
  title: { color: theme.ink, fontFamily: theme.font.heading, fontSize: 22, lineHeight: 26 },
  body: { color: theme.soft, fontFamily: theme.font.body, fontSize: 15, lineHeight: 22 },
  muted: { color: theme.muted, fontSize: 14 },
  note: { fontFamily: theme.font.medium, fontSize: 14, lineHeight: 20 },
  btn: { minHeight: theme.minTarget, minWidth: theme.minTarget, width: '100%', maxWidth: theme.maxWidth, borderRadius: theme.radius.field, alignItems: 'center', justifyContent: 'center', paddingHorizontal: 16, paddingVertical: 10 },
  btnPrimary: { backgroundColor: theme.btn },
  btnPrimaryPressed: { backgroundColor: '#25b56c' },
  btnGhost: { borderWidth: 1, borderColor: theme.pillBorder },
  btnText: { fontFamily: theme.font.semibold, fontSize: 15, textAlign: 'center' },
  off: { opacity: 0.45 }, pressed: { opacity: 0.85 },
  fieldWrap: { gap: 6 },
  label: { color: theme.muted, fontFamily: theme.font.medium, fontSize: 12.5 },
  field: { minHeight: theme.minTarget, borderWidth: 1, borderColor: 'rgba(110,160,230,.65)', borderRadius: theme.radius.field, backgroundColor: theme.panel2, color: theme.ink, paddingHorizontal: 12, fontFamily: theme.font.body, fontSize: 16 },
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

const e = StyleSheet.create({
  root: { flex: 1, backgroundColor: t.bg, backgroundImage: t.background },
  top: { alignItems: 'center', paddingHorizontal: 24, paddingTop: 8 },
  topInner: { width: '100%', maxWidth: theme.maxWidth, minHeight: 48, flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', gap: 16 },
  menu: { width: theme.minTarget, height: theme.minTarget, justifyContent: 'center', alignItems: 'flex-start', gap: 5, borderRadius: theme.radius.field },
  menuSpace: { width: theme.minTarget, height: theme.minTarget },
  scroll: { flexGrow: 1, alignItems: 'center', justifyContent: 'center', paddingHorizontal: 24, paddingTop: 16, paddingBottom: 24 },
  // The scroll container starts at the top. Centering lives on the inner content, which grows with its children.
  scrollStart: { justifyContent: 'flex-start' },
  content: { width: '100%', maxWidth: theme.maxWidth, gap: 16 },
  contentCenter: { flexGrow: 1, justifyContent: 'center' },
  brand: { alignSelf: 'stretch', alignItems: 'center', gap: 6, marginBottom: 12 },
  brandCompact: { flexDirection: 'row', alignItems: 'center', gap: 12, justifyContent: 'center', marginBottom: 8 },
  logoBox: { flexShrink: 0, alignSelf: 'center', overflow: 'visible' },
  logoImage: { width: 56, height: 56 * 209 / 240 },
  logoImageCompact: { width: 44, height: 44 * 209 / 240 },
  // The hero symbol is 240 x 209; keep its proportions and leave room around the edges.
  logo: { width: 56, height: 56 * 209 / 240, maxWidth: '100%', flexShrink: 0, margin: 2 },
  logoCompact: { width: 44, height: 44 * 209 / 240, maxWidth: '100%', flexShrink: 0, margin: 2 },
  brandText: { alignSelf: 'stretch', alignItems: 'center', gap: 4, minWidth: 0, maxWidth: '100%' },
  brandTextCompact: { alignSelf: 'center', flexShrink: 1, alignItems: 'stretch', gap: 0 },
  // Android can clip the last glyph when a custom bold font measures too narrowly.
  brandName: { alignSelf: 'stretch', color: t.white, fontFamily: t.bold, fontSize: 26, lineHeight: 36, letterSpacing: 0, textAlign: 'center', includeFontPadding: true, paddingHorizontal: 6, paddingVertical: 2 },
  brandNameCompact: { fontSize: 22, lineHeight: 32, textAlign: 'left' },
  subtitle: { color: t.green, fontFamily: theme.font.semibold, fontSize: 12, lineHeight: 16, letterSpacing: 1.6, textTransform: 'uppercase', textAlign: 'center', includeFontPadding: true, paddingHorizontal: 4 },
  alignLeft: { textAlign: 'left', paddingLeft: 6 },
  title: { color: t.white, fontFamily: t.bold, fontSize: 32, lineHeight: 38, letterSpacing: -0.8, textAlign: 'center' },
  titleNarrow: { fontSize: 30, lineHeight: 36, letterSpacing: -0.6 },
  body: { color: t.soft, fontSize: 16, lineHeight: 24, textAlign: 'center' },
  muted: { color: t.muted, fontSize: 14, lineHeight: 21 },
  note: { fontSize: 14, lineHeight: 21, textAlign: 'center' },
  btn: { minHeight: 56, paddingHorizontal: 16, paddingVertical: 14, borderRadius: theme.radius.field, borderWidth: 0 },
  btnPrimary: { backgroundColor: '#0b884f', backgroundImage: t.button, boxShadow: '0 8px 24px rgba(15,163,94,.28)' },
  btnPrimaryPressed: { backgroundColor: '#096e40', backgroundImage: 'linear-gradient(135deg,#0c7a48,#096e40)' },
  btnDisabled: { backgroundColor: 'rgba(15,163,94,.18)' },
  btnSubtle: { backgroundColor: 'rgba(255,255,255,.06)', minHeight: 52 },
  btnGhost: { backgroundColor: 'transparent', borderWidth: 0, minHeight: 48, paddingVertical: 10 },
  btnText: { fontFamily: theme.font.semibold, fontSize: 16, lineHeight: 22 },
  fieldWrap: { gap: 8 },
  label: { color: t.soft, fontFamily: theme.font.medium, fontSize: 14, lineHeight: 20 },
  field: { minHeight: 56, backgroundColor: t.bg2, borderWidth: 1, borderColor: 'rgba(159,180,211,.65)', borderRadius: theme.radius.field, paddingHorizontal: 16, paddingVertical: 12, color: t.ink, fontSize: 16 },
  fieldFocused: { borderColor: t.accent },
  check: { gap: 12, minHeight: 48 },
  box: { borderColor: t.muted, backgroundColor: t.bg2 },
  boxOn: { backgroundColor: t.accent, borderColor: t.accent },
  checkText: { color: t.soft, fontSize: 16, lineHeight: 24 },
  steps: { flexDirection: 'row', gap: 8, marginBottom: 8 },
  stepItem: { flex: 1, minWidth: 0, gap: 8, alignItems: 'stretch' },
  stepLine: { height: 2, borderRadius: 1, backgroundColor: t.line },
  stepLineOn: { backgroundColor: t.accent },
  step: { color: t.muted, fontFamily: theme.font.medium, fontSize: 12, lineHeight: 16, textAlign: 'center' },
  stepOn: { color: t.white, fontFamily: theme.font.semibold },
  choices: { flexDirection: 'row', flexWrap: 'wrap', gap: 4, width: '100%', marginVertical: 8, padding: 4, borderRadius: theme.radius.card, backgroundColor: t.bg2 },
  choiceWrap: { flexGrow: 1, minWidth: 0 },
  choice: { minHeight: 48, minWidth: theme.minTarget, alignItems: 'center', justifyContent: 'center', paddingHorizontal: 8, paddingVertical: 12, borderRadius: theme.radius.field },
  choiceOn: { backgroundColor: 'rgba(159,180,211,.18)' },
  choiceText: { color: t.muted, fontFamily: theme.font.medium, fontSize: 15, lineHeight: 21, textAlign: 'center' },
  choiceTextOn: { color: t.green, fontFamily: theme.font.semibold },
  codes: { color: t.white, fontFamily: theme.font.semibold, fontSize: 18, lineHeight: 28, letterSpacing: 0.5, textAlign: 'center' },
  footerText: { fontSize: 14, lineHeight: 20 },
  footer: { alignItems: 'center', paddingHorizontal: 24, paddingTop: 8, paddingBottom: 16 },
  footerInner: { width: '100%', maxWidth: theme.maxWidth },
});

/** Home screens use the open page layout of the web hubs. */
const h = StyleSheet.create({
  root: { backgroundColor: theme.bg, backgroundImage: 'radial-gradient(120% 60% at 85% -10%,rgba(110,160,230,.11),transparent 58%),radial-gradient(90% 50% at -10% 10%,rgba(86,200,232,.04),transparent 60%)' },
  center: { justifyContent: 'flex-start', paddingHorizontal: 20, paddingTop: 24, paddingBottom: 32 },
  content: { width: '100%', maxWidth: theme.maxWidth, gap: 16 },
  title: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 28, lineHeight: 34, letterSpacing: -0.3, marginBottom: 4 },
  titleNarrow: { fontSize: 26, lineHeight: 32 },
  muted: { color: theme.soft, fontFamily: theme.font.body, fontSize: 14, lineHeight: 21 },
  primary: { backgroundImage: 'linear-gradient(135deg,#cdeedd,#19c37d)', borderColor: 'transparent', borderWidth: 1 },
  secondary: { backgroundColor: theme.panel, borderWidth: 0 },
  tabs: { flexDirection: 'row', flexWrap: 'wrap', columnGap: 4, rowGap: 0, borderBottomWidth: 1, borderBottomColor: theme.line2 },
  tab: { minHeight: 48, minWidth: theme.minTarget, paddingHorizontal: 4, paddingVertical: 10, alignItems: 'center', justifyContent: 'center', borderBottomWidth: 2, borderBottomColor: 'transparent' },
  tabOn: { borderBottomColor: theme.champ },
  tabText: { color: theme.soft, fontFamily: theme.font.medium, fontSize: 14, lineHeight: 20, textAlign: 'center' },
  tabTextOn: { color: theme.champ, fontFamily: theme.font.semibold },
  tabTextActiveMeasure: { color: theme.champ, fontFamily: theme.font.semibold, fontSize: 14, lineHeight: 20, textAlign: 'center' },
  empty: { minHeight: 160, paddingHorizontal: 20, paddingVertical: 40, alignItems: 'center', justifyContent: 'center' },
  emptyText: { maxWidth: 320, color: theme.soft, fontFamily: theme.font.body, fontSize: 15, lineHeight: 23, textAlign: 'center' },
  menuButton: { alignItems: 'flex-start', paddingHorizontal: 12, paddingVertical: 10, borderWidth: 0, borderRadius: 10, backgroundColor: 'transparent' },
  menuCurrent: { backgroundColor: 'rgba(25,195,125,.12)', paddingHorizontal: 12 },
  menuText: { color: theme.ink, fontFamily: theme.font.medium, fontSize: 15, lineHeight: 21, textAlign: 'left' },
  menuCurrentText: { color: '#7fe7b6' },
});
