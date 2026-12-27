import * as Linking from 'expo-linking';
import { Body, Button, FOOTER_LINE, Title, Workspace } from '../ui/kit.tsx';
import { isVaultOpen, lockVault } from '../crypto/vault.ts';
import { sessions } from '../state/sessions.ts';

/** S1: lock, sign out, switch role, manage security on the web, delete the account. Shows no tokens, hashes or coordinates. */
export function SettingsScreen({ role, onBack, onSignOut, onDeleteAccount, onMenu }: { role: 'charity' | 'vendor'; onBack: () => void; onSignOut: () => void; onDeleteAccount?: () => void; onMenu?: () => void }) {
  const acct = sessions.account(); const portal = sessions.portal();
  const t = (iso?: string) => (iso ? new Date(iso).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' }) : '—');
  return (
    <Workspace subtitle="Settings" onMenu={onMenu} footer={<Button label="Back" kind="ghost" onPress={onBack} />}>
      <Title>Settings</Title>
      <Body>Signed in as a {role}. Testnet only.</Body>
      {role === 'charity' ? <Body muted>Charity sign-in until {t(portal?.expiresAt)} · VeriChar sign-in until {t(acct?.expiresAt)}</Body> : null}
      {role === 'charity' ? <Button label={isVaultOpen() ? 'Lock now' : 'Locked'} kind="ghost" disabled={!isVaultOpen()} onPress={() => { lockVault(); onBack(); }} /> : null}
      <Button label="Manage passcode and 2-step on verichar.net" kind="ghost" onPress={() => { void Linking.openURL('https://verichar.net/account'); }} />
      <Button label="Sign out and switch role" kind="danger" onPress={onSignOut} />
      {acct && onDeleteAccount ? <Button label="Delete account" kind="ghost" hint="Erases your VeriChar account for good" onPress={onDeleteAccount} /> : null}
      <Body muted>{FOOTER_LINE}</Body>
    </Workspace>
  );
}
