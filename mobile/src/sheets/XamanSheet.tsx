/**
 * X1 "Sign in Xaman" sheet: Open Xaman, I've signed (continue), Cancel; countdown to the 5-minute payload limit;
 * "Xaman didn't open" panel when the app never left the foreground within 1.5 s (no canOpenURL). No manual signing.
 */
import { useContext, useEffect, useRef, useState } from 'react';
import { AppLockedContext } from '../screens/LockScreen.tsx';
import { AppState, Modal, StyleSheet, Text, View } from 'react-native';
import { Body, Button, Note, Title } from '../ui/kit.tsx';
import { theme } from '../ui/theme.ts';
import { NOT_INSTALLED_MS } from '../auth/xamanSession.ts';

export interface XamanSheetProps {
  visible: boolean; purpose: string; expiresAt: string | null; status: string | null; busy?: boolean; sendsFunds?: boolean;
  onOpen: () => Promise<boolean>; onCheck: () => void; onCancel: () => void;
}
const XAMAN_PAYLOAD_SECONDS = 300;

export function XamanSheet(p: XamanSheetProps) {
  const locked = useContext(AppLockedContext);
  const [left, setLeft] = useState(XAMAN_PAYLOAD_SECONDS);
  const [notOpened, setNotOpened] = useState(false);
  const opened = useRef(false);
  const notOpenedTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const clearNotOpenedTimer = () => {
    if (notOpenedTimer.current) { clearTimeout(notOpenedTimer.current); notOpenedTimer.current = null; }
  };
  useEffect(() => {
    if (!p.visible) { clearNotOpenedTimer(); setNotOpened(false); return undefined; }
    if (!p.expiresAt) return undefined;
    const end = Math.min(Date.parse(p.expiresAt), Date.now() + XAMAN_PAYLOAD_SECONDS * 1000);
    setNotOpened(false);
    setLeft(Math.max(0, Math.round((end - Date.now()) / 1000)));
    const t = setInterval(() => setLeft(Math.max(0, Math.round((end - Date.now()) / 1000))), 1000);
    return () => clearInterval(t);
  }, [p.visible, p.expiresAt]);
  useEffect(() => {
    const sub = AppState.addEventListener('change', (s) => {
      clearNotOpenedTimer();
      if (s !== 'active') { opened.current = true; setNotOpened(false); }
    });
    return () => { clearNotOpenedTimer(); sub.remove(); };
  }, []);
  const open = async () => {
    clearNotOpenedTimer();
    opened.current = false; setNotOpened(false);
    let didOpen = false;
    try { didOpen = await p.onOpen(); } catch { setNotOpened(true); return; }
    if (!didOpen) { clearNotOpenedTimer(); setNotOpened(false); return; }
    notOpenedTimer.current = setTimeout(() => {
      notOpenedTimer.current = null;
      if (!opened.current) setNotOpened(true);
    }, NOT_INSTALLED_MS);
  };
  const mm = Math.floor(left / 60); const ss = String(left % 60).padStart(2, '0');
  return (
    <Modal visible={p.visible && !locked} transparent animationType="slide" onRequestClose={p.onCancel}>
      <View style={st.scrim}>
        <View style={st.sheet} accessibilityViewIsModal>
          <Title>Approve in Xaman</Title>
          <Body>{p.purpose}{p.sendsFunds ? '' : ' This sends no money and costs nothing.'}</Body>
          <Text style={st.timer} accessibilityLabel={`Time left about ${mm} minutes`}>{left > 0 ? `Time left ${mm}:${ss}` : 'If you already opened the request in Xaman, finish there and tap “I’ve signed, continue”.'}</Text>
          {p.status ? <Note kind="info">{p.status}</Note> : null}
          {notOpened ? <Note kind="warn">Xaman didn't open. Install Xaman from the App Store or Google Play, then tap Open Xaman again.</Note> : null}
          <Button label="Open Xaman" onPress={() => { void open(); }} disabled={left === 0} />
          <Button label="I've signed, continue" kind="ghost" onPress={p.onCheck} busy={p.busy} />
          <Button label="Cancel" kind="ghost" onPress={p.onCancel} />
        </View>
      </View>
    </Modal>
  );
}
const st = StyleSheet.create({
  scrim: { flex: 1, justifyContent: 'flex-end', backgroundColor: 'rgba(0,0,0,.6)' },
  sheet: { backgroundColor: theme.panel, borderTopLeftRadius: theme.radius.card, borderTopRightRadius: theme.radius.card, borderColor: theme.line2, borderWidth: 1, padding: 18, gap: 10, alignItems: 'stretch' },
  timer: { color: theme.champ, fontFamily: theme.font.medium, fontSize: 13.5 },
});
