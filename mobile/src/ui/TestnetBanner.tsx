import { StyleSheet, Text, View } from 'react-native';
import { theme } from './theme.ts';

/** Permanent, never dismissible. This build only ever talks to the VeriChar Testnet API. */
export function TestnetBanner() {
  return (
    <View style={s.chip} accessibilityRole="text" accessibilityLabel="Testnet only. Practice mode, no real money.">
      <View style={s.dot} />
      <Text style={s.text}>Testnet only</Text>
    </View>
  );
}
const s = StyleSheet.create({
  chip: { flexDirection: 'row', alignItems: 'center', gap: 8, borderWidth: 1, borderColor: theme.pillBorder, borderRadius: theme.radius.chip, paddingVertical: 6, paddingHorizontal: 12 },
  dot: { width: 8, height: 8, borderRadius: 4, backgroundColor: theme.amber },
  text: { color: theme.soft, fontSize: 12.5, fontFamily: theme.font.medium },
});
