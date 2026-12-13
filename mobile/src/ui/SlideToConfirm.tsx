/**
 * Green slide-to-confirm (charity.html:201-209: 44 pt knob, 52 pt track). Completes at >= 95 %.
 * Accessible alternative: accessibilityRole "adjustable" with an "activate" action (double-tap "Confirm delivery").
 */
import { useRef, useState } from 'react';
import { Animated, PanResponder, StyleSheet, Text, View, type LayoutChangeEvent } from 'react-native';
import { theme } from './theme.ts';

export function SlideToConfirm({ label, disabled, reason, onComplete }: { label: string; disabled: boolean; reason?: string; onComplete: () => void }) {
  const x = useRef(new Animated.Value(0)).current;
  const [width, setWidth] = useState(0);
  const max = Math.max(0, width - theme.slide.knob - 8);
  const done = useRef(false);
  const pan = PanResponder.create({
    onStartShouldSetPanResponder: () => !disabled,
    onMoveShouldSetPanResponder: () => !disabled,
    onPanResponderMove: (_e, g) => x.setValue(Math.min(max, Math.max(0, g.dx))),
    onPanResponderRelease: (_e, g) => {
      if (max > 0 && g.dx >= max * 0.95 && !done.current) { done.current = true; x.setValue(max); onComplete(); setTimeout(() => { done.current = false; Animated.spring(x, { toValue: 0, useNativeDriver: false }).start(); }, 600); }
      else Animated.spring(x, { toValue: 0, useNativeDriver: false }).start();
    },
  });
  return (
    <View
      onLayout={(e: LayoutChangeEvent) => setWidth(e.nativeEvent.layout.width)}
      style={[st.track, disabled && st.off]}
      accessible accessibilityRole="adjustable" accessibilityLabel={label}
      accessibilityHint={disabled ? reason : 'Double-tap to confirm delivery'}
      accessibilityState={{ disabled }}
      accessibilityActions={[{ name: 'activate', label: 'Confirm delivery' }]}
      onAccessibilityAction={(e) => { if (e.nativeEvent.actionName === 'activate' && !disabled) onComplete(); }}
    >
      <Text style={st.text}>{disabled && reason ? reason : label}</Text>
      <Animated.View {...pan.panHandlers} style={[st.knob, { transform: [{ translateX: x }] }]}><Text style={st.arrow}>›</Text></Animated.View>
    </View>
  );
}
const st = StyleSheet.create({
  track: { height: theme.slide.track, borderRadius: 999, backgroundColor: theme.em, justifyContent: 'center', paddingHorizontal: 4, width: '100%' },
  off: { opacity: 0.45 },
  text: { position: 'absolute', alignSelf: 'center', color: '#04140c', fontFamily: theme.font.semibold, fontSize: 14.5 },
  knob: { width: theme.slide.knob, height: theme.slide.knob, borderRadius: 22, backgroundColor: '#f2fff8', alignItems: 'center', justifyContent: 'center' },
  arrow: { color: '#04140c', fontSize: 24, fontWeight: '700' },
});
