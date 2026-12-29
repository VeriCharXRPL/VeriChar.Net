import { useState } from 'react';
import { Body, Button, Field, Note, Steps, Title, Workspace } from '../ui/kit.tsx';
import { plain } from '../ui/copy.ts';
import { DELETE_WORD, deleteAccount, deleteProblem, type DeleteDeps } from '../flows/deleteAccount.ts';
import { usePrivateScreen } from '../platform/privacyScreen.ts';

/** What deleting does, in plain words (shown before the confirmation step). */
export const DELETE_ACCOUNT_POINTS = [
  'Your sign-in email or phone, passcode check, 2-step settings and recovery codes are erased.',
  'You are signed out on every device, and VeriChar notifications stop.',
  'Face ID or fingerprint unlock saved on this phone is removed.',
  'This cannot be undone. You can make a new account later.',
] as const;

/** S2: delete account. Step 1 explains, step 2 asks for the passcode and the word DELETE. */
export function DeleteAccountScreen({ deps, onBack, onDeleted }: { deps: DeleteDeps; onBack: () => void; onDeleted: () => void }) {
  usePrivateScreen('delete-account');
  const [step, setStep] = useState(0);
  const [passcode, setPasscode] = useState('');
  const [typed, setTyped] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const run = async () => {
    setBusy(true); setMsg(null);
    const out = await deleteAccount(deps, passcode, typed);
    setPasscode('');
    setBusy(false);
    if (out.deleted) onDeleted(); else setMsg(plain(out.code));
  };
  return (
    <Workspace subtitle="Settings" footer={<Button label={step === 0 ? 'Keep my account' : 'Back'} kind="ghost" disabled={busy} onPress={step === 0 ? onBack : () => { setMsg(null); setStep(0); }} />}>
      <Steps labels={['What happens', 'Confirm']} at={step} />
      {step === 0 ? (
        <>
          <Title>Delete your account</Title>
          {DELETE_ACCOUNT_POINTS.map((p) => <Body key={p}>{'• ' + p}</Body>)}
          <Note kind="info">VeriChar never holds your money, so nothing is moved or kept for you. Gift and delivery receipts that are already public records stay as they are and cannot be changed by anyone, including VeriChar.</Note>
          <Button label="Continue to delete" kind="danger" onPress={() => setStep(1)} />
        </>
      ) : (
        <>
          <Title>Confirm it's you</Title>
          <Body>Enter your VeriChar passcode, then type {DELETE_WORD} to delete your account for good.</Body>
          <Field label="Your VeriChar passcode" value={passcode} onChangeText={setPasscode} secureTextEntry autoComplete="current-password" textContentType="password" />
          <Field label={'Type ' + DELETE_WORD + ' to confirm'} value={typed} onChangeText={setTyped} autoCapitalize="characters" autoCorrect={false} />
          {msg ? <Note kind="err">{msg}</Note> : null}
          <Button label="Delete my account" kind="danger" busy={busy} disabled={deleteProblem(passcode, typed) !== null} onPress={() => { void run(); }} />
        </>
      )}
    </Workspace>
  );
}
