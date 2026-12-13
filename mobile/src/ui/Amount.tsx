/**
 * M6 (Brianne's rule): rows show the plain dollar amount; tapping (pressing) it toggles the need's exact settlement
 * amount on the line below. Nothing extra is shown by default, and with no stored dollar amount the plain fallback
 * is not tappable. The settlement unit comes from the server's need record (money.ts settlement), never a guess.
 */
import { Text, type StyleProp, type TextStyle } from 'react-native';
import { amountView } from './money.ts';

type Source = Record<string, unknown> | null | undefined;

/** The dollar amount, as a tappable nested text when there is something to reveal. */
export function AmountText({ sources, open, onToggle, style }: { sources: Source[]; open: boolean; onToggle: () => void; style?: StyleProp<TextStyle> }) {
  const v = amountView(...sources);
  if (!v.reveal) return <Text style={style}>{v.text}</Text>;
  return (
    <Text style={[style, { textDecorationLine: 'underline', textDecorationStyle: 'dotted' }]} accessibilityRole="button"
      accessibilityHint="Shows or hides the settlement amount" accessibilityState={{ expanded: open }} onPress={onToggle}>
      {v.text}
    </Text>
  );
}

/** The revealed settlement line (only while open). */
export function AmountReveal({ sources, open, style }: { sources: Source[]; open: boolean; style?: StyleProp<TextStyle> }) {
  const v = amountView(...sources);
  return open && v.reveal ? <Text style={style} accessibilityLiveRegion="polite">{v.reveal}</Text> : null;
}
