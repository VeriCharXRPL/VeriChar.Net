/**
 * Institutional horizontal sub-navigation for the Vendor workspace.
 * Mirrors the web vendor hub tabs without touching Sidebar.tsx.
 */
import { Pressable, ScrollView, StyleSheet, Text } from 'react-native';
import { theme } from '../../ui/theme.ts';

export type VendorTabRoute = 'vendor-orders' | 'vendor-shipping' | 'vendor-profile' | 'vendor-earnings';

const TABS: readonly { id: VendorTabRoute; label: string }[] = [
  { id: 'vendor-orders', label: 'Overview & Orders' },
  { id: 'vendor-shipping', label: 'Shipping' },
  { id: 'vendor-profile', label: 'Payouts & Profile' },
  { id: 'vendor-earnings', label: 'Earnings' },
];

export function VendorTabs({ active, onSelect }: { active: VendorTabRoute; onSelect?: (next: VendorTabRoute) => void }) {
  if (!onSelect) return null;
  return (
    <ScrollView
      horizontal
      showsHorizontalScrollIndicator={false}
      contentContainerStyle={st.bar}
      accessibilityRole="tablist"
    >
      {TABS.map((t) => {
        const on = t.id === active;
        return (
          <Pressable
            key={t.id}
            onPress={() => { if (!on) onSelect(t.id); }}
            accessibilityRole="tab"
            accessibilityState={{ selected: on }}
            style={({ pressed }) => [st.tab, on && st.tabOn, pressed && st.pressed]}
          >
            <Text style={[st.label, on && st.labelOn]} numberOfLines={1}>{t.label}</Text>
          </Pressable>
        );
      })}
    </ScrollView>
  );
}

const st = StyleSheet.create({
  bar: { flexDirection: 'row', gap: 6, paddingBottom: 4, borderBottomWidth: 1, borderColor: theme.line2 },
  tab: {
    minHeight: theme.minTarget,
    minWidth: theme.minTarget,
    paddingHorizontal: 14,
    paddingVertical: 10,
    borderRadius: theme.radius.field,
    alignItems: 'center',
    justifyContent: 'center',
  },
  tabOn: { backgroundColor: theme.btn },
  label: { color: theme.soft, fontFamily: theme.font.medium, fontSize: 14 },
  labelOn: { color: theme.btnInk, fontFamily: theme.font.semibold },
  pressed: { opacity: 0.8 },
});
