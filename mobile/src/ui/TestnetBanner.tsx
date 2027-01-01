import { StyleSheet, Text, View } from 'react-native';
import { theme } from './theme.ts';

/** Permanent, never dismissible. This build only ever talks to the VeriChar Testnet API. */
export function TestnetBanner({ quiet = false }: { quiet?: boolean }) {
  return (
    <View style={[s.chip, quiet && s.quiet]} accessibilityRole="text" accessibilityLabel="Testnet only. Practice mode, no real money.">
      <View style={s.dot} />
      <Text style={s.text} numberOfLines={1} maxFontSizeMultiplier={1.15}>Testnet only</Text>
    </View>
  );
}
const s = StyleSheet.create({
  quiet: { borderWidth: 0, paddingHorizontal: 0 },
  chip: { flexDirection: 'row', alignItems: 'center', flexShrink: 0, gap: 6, borderWidth: 1, borderColor: theme.pillBorder, borderRadius: theme.radius.chip, paddingVertical: 5, paddingHorizontal: 10 },
  dot: { width: 7, height: 7, borderRadius: 4, backgroundColor: theme.amber, flexShrink: 0 },
  text: { color: theme.soft, fontSize: 12.5, lineHeight: 16, fontFamily: theme.font.medium, includeFontPadding: false, flexShrink: 0 },
});
