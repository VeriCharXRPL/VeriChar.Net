import { Body, Button, FOOTER_LINE, Title, Workspace } from '../ui/kit.tsx';
import type { CompanionRole } from '../security/scopeGuard.ts';

/** Charity, vendor, or donor. Clinician and care screens are not in this app. */
export function RoleScreen({ onPick }: { onPick: (r: CompanionRole) => void }) {
  return (
    <Workspace entry subtitle="Companion" footer={<Body muted>{FOOTER_LINE}</Body>}>
      <Title>Who are you here as?</Title>
      <Body>Pick once. You can switch in Settings.</Body>
      <Button label="I'm a charity: confirm deliveries" onPress={() => onPick('charity')} />
      <Button label="I'm a vendor: send proof of delivery" kind="ghost" subtle onPress={() => onPick('vendor')} />
      <Button label="I'm a donor: give to a verified need" kind="ghost" subtle onPress={() => onPick('donor')} />
    </Workspace>
  );
}
