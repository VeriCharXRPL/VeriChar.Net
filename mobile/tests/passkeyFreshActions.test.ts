/* eslint-disable @typescript-eslint/no-explicit-any */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';
import { ApiError } from '../src/api/client.ts';
import { plain, say } from '../src/ui/copy.ts';
import { createXamanSession, isTerminalXamanOutcome, outcomeCopy } from '../src/auth/xamanSession.ts';
import { assertSafeXamanSignUrl } from '../src/auth/xaman.ts';
import Vault from '../src/crypto/shared/keyVault.js';
import { theme } from '../src/ui/theme.ts';

type Any = any;
const read = (f: string) => readFileSync(new URL('../' + f, import.meta.url).pathname, 'utf8');
const compile = (s: string) => ts.transpileModule(s, {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.React },
}).outputText;
const UUID = '0b7c5a52-6b7e-4c1d-9a51-0d2b6f7e8a90';

function declarations(file: string, names: string[]): string {
  const src = read(file);
  const tree = ts.createSourceFile(file, src, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const found = new Map<string, string>();
  const visit = (node: ts.Node) => {
    if (ts.isVariableStatement(node)) {
      for (const d of node.declarationList.declarations) {
        if (ts.isIdentifier(d.name) && names.includes(d.name.text)) found.set(d.name.text, node.getText(tree));
      }
    } else if (ts.isFunctionDeclaration(node) && node.name && names.includes(node.name.text)) {
      found.set(node.name.text, node.getText(tree));
    }
    ts.forEachChild(node, visit);
  };
  visit(tree);
  for (const n of names) assert.ok(found.has(n), file + ': ' + n);
  return names.map((n) => found.get(n)).join('\n');
}

function load(file: string, mocks: Record<string, Any>, extra: Record<string, Any> = {}): Any {
  const module = { exports: {} as Any };
  vm.runInNewContext(compile(read(file)), {
    module, exports: module.exports, console, crypto, btoa, atob, Uint8Array, Error, Promise, process, setTimeout, clearTimeout,
    ...extra,
    require: (name: string) => {
      if (name in mocks) return mocks[name];
      if (name === './credentialOperation.ts') return load('src/auth/credentialOperation.ts', {});
      throw new Error('Unexpected import in ' + file + ': ' + name);
    },
  });
  return module.exports;
}

function evaluate(file: string, names: string[], ctx: Any): Any {
  vm.createContext(ctx);
  vm.runInContext(compile(declarations(file, names) + '\nglobalThis.out = {' + names.join(',') + '};'), ctx);
  return ctx.out;
}

async function until(check: () => boolean) {
  for (let i = 0; i < 300; i++) {
    if (check()) return;
    await new Promise((r) => setTimeout(r, 10));
  }
  throw new Error('timed out');
}

async function fixture() {
  const prf = new Uint8Array(32).fill(9);
  const accountId = 'acct';
  const made = await Vault.createVault({ passcode: 'correct horse 42', accountId });
  const record = await Vault.addPrfSlot(made.record, {
    dek: made.dek, payload: made.payload, prfOutput: prf, credentialId: 'cred',
    prfSalt: Buffer.alloc(32, 3).toString('base64url'), rpId: 'verichar.net', accountId,
  });
  const events: string[] = [];
  const state = { fresh: false, cancel: true, opened: null as Any, signed: false, saved: null as Any, grants: [] as Any[] };
  const api: Any = {
    // The session was just created by passkey sign-in; the vault is withheld until a new check.
    getVault: async () => {
      if (!state.fresh) throw new ApiError(403, 'step_up_required', {
        error: 'step_up_required',
        vaultUnlock: { publicKeys: record.publicKeys, slots: record.slots.filter((s: Any) => s.kind === 'webauthn_prf').map((s: Any) => ({ kind: s.kind, credentialId: s.credentialId, prfSalt: s.prfSalt, rpId: s.rpId })) },
      });
      return { vault: record, vaultVersion: 2 };
    },
    getVaultMetadata: async () => ({ vault: { publicKeys: record.publicKeys, slots: record.slots.map((s: Any) => ({ kind: s.kind })) }, vaultVersion: 2 }),
    passkeyStepUpOptions: async () => ({ challengeId: 'c', publicKey: { challenge: 'step-challenge', rpId: 'verichar.net', allowCredentials: [{ type: 'public-key', id: 'cred' }] } }),
    passkeyStepUpVerify: async (_id: string, credential: Any, includeVault: boolean, grant?: Any) => {
      state.grants.push(grant ? JSON.parse(JSON.stringify(grant)) : null);
      assert.ok(credential.response.authenticatorData);
      assert.equal(JSON.stringify(credential).includes('prf'), false);
      state.fresh = true; events.push('verified');
      return { steppedUp: true, ...(includeVault ? { vault: record, vaultVersion: 2 } : {}) };
    },
    getSession: async () => ({ passkeyRegistered: true, session: { stepUpFresh: state.fresh } }),
  };
  const signatureRequest = async (delivery = false) => {
    if (!state.fresh) throw new ApiError(403, 'step_up_required');
    if (!delivery) state.fresh = false; // vendor proofs spend the check
    events.push('Xaman request');
    return { requestId: UUID, requestSecret: 'a'.repeat(64), expiresAt: new Date(Date.now() + 600000).toISOString(), xaman: { signUrl: 'https://xumm.app/sign/' + UUID } };
  };
  api.decideDelivery = async () => signatureRequest(true);
  api.submitProof = async () => signatureRequest(false);

  const passkeys = load('src/auth/passkeys.ts', {
    'react-native': { Platform: { OS: 'android' } },
    'expo-constants': { __esModule: true, default: { expoConfig: { extra: { variant: 'production' } } } },
    'react-native-passkeys': {
      isSupported: () => true,
      create: async () => { throw new Error('unexpected registration'); },
      get: async (options: Any) => {
        if (state.cancel) { state.cancel = false; events.push('cancel'); return null; }
        events.push('fingerprint');
        assert.equal(options.userVerification, 'required');
        const data = Buffer.alloc(37); data[32] = 5;
        return {
          id: 'cred', rawId: 'cred', type: 'public-key',
          response: { clientDataJSON: 'client-' + options.challenge, authenticatorData: data.toString('base64url'), signature: 's' },
          clientExtensionResults: { prf: { results: { first: Buffer.from(prf).toString('base64url') } } },
        };
      },
    },
    '../api/client.ts': { ApiError },
    '../ui/copy.ts': { plain },
    '../crypto/shared/keyVault.js': { __esModule: true, default: Vault },
  });

  const slots: Any[] = [];
  let index = 0;
  const React: Any = {
    useState(init: Any) { const k = index++; if (!(k in slots)) slots[k] = init; return [slots[k], (v: Any) => { slots[k] = typeof v === 'function' ? v(slots[k]) : v; }]; },
    useContext: () => false,
    createElement: (type: Any, props: Any, ...children: Any[]) => ({ type, props: { ...(props || {}), children } }),
  };
  const sessions = { account: () => ({ expiresAt: new Date(Date.now() + 3600000).toISOString() }) };
  const cryptoVault = {
    deriveAuthVerifier: async () => '', isVaultOpen: () => Boolean(state.opened),
    openVaultWithPasscode: async () => { throw new Error('unexpected passcode'); },
    setOpen: (payload: Any) => { state.opened = payload; }, wipe: (b: Uint8Array) => b.fill(0),
  };
  const names = ['Body', 'Button', 'Check', 'Field', 'Note', 'Row', 'Title'];
  const ui = Object.fromEntries(names.map((n) => [n, n]));
  const sheet = load('src/sheets/StepUpSheet.tsx', {
    react: { ...React, default: React },
    '../platform/privacyScreen.ts': { usePrivateScreen() {} },
    '../screens/LockScreen.tsx': { AppLockedContext: {} },
    'react-native': { Modal: 'Modal', View: 'View', StyleSheet: { create: (s: Any) => s } },
    '../api/client.ts': { ApiError },
    '../auth/passkeys.ts': passkeys,
    '../ui/kit.tsx': ui,
    '../ui/theme.ts': { theme },
    '../ui/copy.ts': { say },
    '../crypto/vault.ts': cryptoVault,
    '../crypto/shared/keyVault.js': { __esModule: true, default: Vault },
    '../state/sessions.ts': { sessions },
  }, { React });

  let sheetVisible = false;
  let props: Any = { visible: true, api, accountId, hardware: null };
  const signerCtx: Any = {
    useCallback: (fn: Any) => fn,
    stepWaiter: { current: null }, waiter: { current: null }, signOwners: { current: new Map() },
    setStepUp: (v: boolean) => { sheetVisible = v; if (v) slots.length = 0; },
    setStepUpGrant: (grant: Any) => { props.grant = grant; },
    setSheet() {}, setStatus() {}, recoveredWaiters: { current: new Set() },
    isTerminalXamanOutcome, outcomeCopy, isWalletReverify: () => false,
    identityRef: { current: {} }, openBootSheet: async () => false,
  };
  props = {
    ...props,
    onDone: () => { sheetVisible = false; const w = signerCtx.stepWaiter.current; signerCtx.stepWaiter.current = null; w?.(true); },
    onCancel: () => { sheetVisible = false; const w = signerCtx.stepWaiter.current; signerCtx.stepWaiter.current = null; w?.(false); },
  };
  const openedUrls: string[] = [];
  const xaman = createXamanSession({
    save: async (r) => { state.saved = r; }, load: async () => state.saved, clear: async () => { state.saved = null; },
    openUrl: async (url) => { openedUrls.push(url); events.push('open Xaman'); },
    finish: async () => {
      if (!state.signed) return { pending: true };
      events.push('finish');
      return { pending: false, proof: { status: 'pending' } };
    },
  });
  signerCtx.session = xaman;
  const signer = evaluate('src/flows/signer.tsx', ['pendingGrant', 'confirmItsYou', 'finishWith', 'onOutcome', 'sign'], signerCtx);

  const buttons = (node: Any, out: Any[] = []): Any[] => {
    if (!node || typeof node !== 'object') return out;
    if (Array.isArray(node)) { for (const n of node) buttons(n, out); return out; }
    if (node.props) { if (node.props.label && node.props.onPress) out.push(node.props); buttons(node.props.children, out); }
    return out;
  };
  const press = async (label: string) => {
    index = 0;
    const tree = sheet.StepUpSheet(props);
    const b = buttons(tree).find((x) => x.label === label);
    assert.ok(b, label);
    b.onPress();
    await new Promise((r) => setTimeout(r, 10));
  };
  const messages: Any[] = [];
  return { api, events, state, passkeys, sessions, cryptoVault, signer, messages, openedUrls, xaman, press, visible: () => sheetVisible, accountId };
}

for (const action of ['delivery', 'proof', 'veripro'] as const) {
  test('mobile ' + action + ': fingerprint, one Xaman request, direct return, no second fingerprint', async () => {
    const f = await fixture();
    const now = new Date().toISOString();
    let completed = false;
    let pending: Any = null;
    const ctx: Any = {
      ready: true, setBusy() {}, setMsg: (m: Any) => f.messages.push(m), signer: f.signer,
      currentFix: async () => ({ latitude: 1, longitude: 1 }), buildLocationBlock: () => ({ consent: true }),
      consentAt: now, photoMeta: 'photo', fix: { latitude: 1, longitude: 1 }, proof: { id: 'proof' }, api: f.api,
      clearPrivate() {}, onConfirmed: () => { completed = true; }, onSent: () => { completed = true; }, say, ApiError,
      gift: { gift: { escrowId: 'escrow' } }, problem: null, currentDeliveredIso: () => now,
      hasDeliveryDetails: false, items: [], evidenceProblem: () => null,
      live: { escrow: { id: 'escrow' } }, photo: { kind: 'photo' }, invoice: { kind: 'invoice' }, session: {},
      accountState: async () => 'ready', setGate() {}, setPending: (p: Any) => { pending = p; },
      assertSafeXamanSignUrl, openUrl: async (url: string) => { f.openedUrls.push(url); f.events.push('open Xaman'); },
    };

    let run: () => Promise<void>;
    if (action === 'delivery') run = evaluate('src/screens/charity/ConfirmWorkspace.tsx', ['confirm'], ctx).confirm;
    else if (action === 'proof') run = evaluate('src/screens/vendor/ProofWorkspace.tsx', ['send'], ctx).send;
    else run = evaluate('src/veripro/VeriProApp.tsx', ['send'], ctx).send;

    const cancelled = run();
    await until(() => f.visible());
    try {
      await f.press('Use Face ID or fingerprint');
      await until(() => f.events.includes('cancel'));
      assert.equal(f.events.includes('Xaman request'), false);
    } finally {
      if (f.visible()) await f.press('Cancel');
      await Promise.race([cancelled, new Promise((r) => setTimeout(r, 100))]);
    }
    assert.equal(f.state.opened, null);
    assert.deepEqual(f.openedUrls, []);

    f.events.length = 0;
    const running = run();
    await until(() => f.visible());
    await f.press('Use Face ID or fingerprint');
    await until(() => f.openedUrls.length === 1);
    assert.deepEqual(f.events, ['fingerprint', 'verified', 'Xaman request', 'open Xaman'], JSON.stringify(f.messages));
    assert.ok(f.state.opened);
    assert.deepEqual(f.state.grants, [action === 'delivery' ? { action: 'delivery_confirm', resourceId: 'proof' } : { action: 'proof_submit', resourceId: 'escrow' }]);

    f.state.signed = true;
    if (action !== 'veripro') {
      assert.equal(f.openedUrls[0], 'xumm://xumm.app/sign/' + UUID);
      const result = await f.xaman.resolvePending('link', 'verichar://xaman/return?k=' + (action === 'delivery' ? 'decision' : 'proof') + '&r=' + UUID);
      await f.signer.onOutcome(result);
    }
    await running;
    if (action !== 'veripro') {
      assert.equal(completed, true);
      assert.deepEqual(f.events, ['fingerprint', 'verified', 'Xaman request', 'open Xaman', 'finish']);
    }
    assert.equal(f.visible(), false);
    assert.equal(f.openedUrls.length, 1);
    void pending;
  });
}

test('mobile vault: cancelled fingerprint keeps it closed; one fresh fingerprint opens it without Xaman', async () => {
  const f = await fixture();
  const ctx: Any = {
    fetchProtectedVault: f.passkeys.fetchProtectedVault, isProtectedVault: f.passkeys.isProtectedVault,
    unlockVaultWithAccountPasskey: f.passkeys.unlockVaultWithAccountPasskey,
    appendPasskeyDiagnostic: f.passkeys.appendPasskeyDiagnostic,
    role: 'vendor', api: f.api, ApiError, accountId: f.accountId, acct: f.sessions.account(),
    setMsg: (m: Any) => f.messages.push(m),
    run: async (fn: () => Promise<void>) => {
      try { await fn(); } catch (e) { f.messages.push({ kind: 'err', text: e instanceof Error ? e.message : String(e) }); }
    },
    PasskeyVaultMessage: Error,
    setOpen: f.cryptoVault.setOpen, wipe: f.cryptoVault.wipe, vaultChanged() {},
    afterVaultUnlock: async () => {},
  };
  const settings = evaluate('src/screens/SettingsScreen.tsx', ['fetchVaultOrNone', 'unlockVaultPasskey'], ctx);
  await settings.unlockVaultPasskey();
  assert.equal(f.state.opened, null);
  assert.deepEqual(f.events, ['cancel']);
  await settings.unlockVaultPasskey();
  assert.ok(f.state.opened, JSON.stringify(f.messages));
  assert.deepEqual(f.events, ['cancel', 'fingerprint', 'verified']);
  assert.deepEqual(f.openedUrls, []);
});

test('mobile vault already open on the phone: a new action still needs exactly one fingerprint', async () => {
  const f = await fixture();
  f.state.opened = { keys: [] };
  f.state.cancel = false;
  const running = f.signer.confirmItsYou({ action: 'delivery_confirm', resourceId: 'proof' });
  await f.press('Use Face ID or fingerprint');
  try { await until(() => !f.visible()); } catch (e) { await f.press('Cancel'); throw e; }
  assert.equal(await running, true);
  assert.deepEqual(f.events, ['fingerprint', 'verified']);
  assert.deepEqual(f.state.grants, [{ action: 'delivery_confirm', resourceId: 'proof' }]);
});
