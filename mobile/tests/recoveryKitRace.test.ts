/** The device that loses a Recovery Kit race is told which kit is active. */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import ts from 'typescript';
import { plain, say } from '../src/ui/copy.ts';

type Any = any;
const root = fileURLToPath(new URL('..', import.meta.url).href);
const settings = readFileSync(root + '/src/screens/SettingsScreen.tsx', 'utf8');
const NOTICE = 'This vault already has a Vault Recovery Kit. The saved kit was kept.';

class ApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string) { super(code); this.status = status; this.code = code; }
}

function code(): string {
  const a = settings.indexOf('  const mergeMigrationSlots = (');
  const b = settings.indexOf('  const afterVaultUnlock = async');
  const c = settings.indexOf('  const createRecoveryKit = () =>');
  const d = settings.indexOf('  const addPasskey = () =>');
  assert.ok(a >= 0 && b > a && c > b && d > c);
  const src = settings.slice(a, b) + '\n' + settings.slice(c, d) + '\nscope.finishMigration = finishMigration;\nscope.createRecoveryKit = createRecoveryKit;';
  return ts.transpileModule('(async function () {\n' + src + '\n})', { compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText;
}

const legacy = () => ({ vaultVersion: 1, slots: [{ kind: 'passcode' }, { kind: 'webauthn_prf', credentialId: 'p' }] });
const mine = () => ({ vaultVersion: 2, slots: [{ kind: 'passcode' }, { kind: 'webauthn_prf', credentialId: 'p' }, { kind: 'recovery', id: 'aaaaaaaaaaaaaaaa' }] });
const other = () => ({ vaultVersion: 2, slots: [{ kind: 'webauthn_prf', credentialId: 'p' }, { kind: 'recovery', id: 'bbbbbbbbbbbbbbbb' }] });

async function setup(state: Record<string, Any>, saves: Array<ApiError | null>) {
  const scope: Any = {};
  const hasSlot = (r: Any, k: string) => Boolean(r && r.slots.some((x: Any) => x.kind === k));
  state.reads = 0;
  const ctx: Any = {
    scope, ApiError, plain, say, accountId: 'acct', role: 'vendor',
    openVaultDek: () => new Uint8Array(32), openVaultPayload: () => ({}),
    hasSlot, hasRecoverySlot: (r: Any) => hasSlot(r, 'recovery'),
    last4: (k: string) => k.slice(-4), kitConfirm: 'ABCD',
    fetchVaultOrNone: async () => { state.reads += 1; return state.server ? { vault: structuredClone(state.server), vaultVersion: state.server.vaultVersion } : null; },
    refresh: async () => {},
    Vault: {
      hasPasscodeSlot: (r: Any) => hasSlot(r, 'passcode'),
      removePasscodeSlot: async (r: Any, o: Any) => ({ ...structuredClone(r), vaultVersion: o.targetVersion, slots: r.slots.filter((s: Any) => s.kind !== 'passcode') }),
      addRecoverySlot: async (r: Any) => ({ record: { ...structuredClone(r), vaultVersion: r.vaultVersion + 1, slots: [...r.slots, { kind: 'recovery', id: 'aaaaaaaaaaaaaaaa' }] }, recoveryKey: 'KEY-ABCD', recoveryId: 'aaaaaaaaaaaaaaaa' }),
      formatRecoveryKitText: () => 'kit text',
    },
    api: {
      saveVault: async (r: Any) => {
        const err = saves.shift();
        if (err) { if (state.afterConflict) state.server = state.afterConflict; throw err; }
        state.server = structuredClone(r);
      },
    },
    run: async (fn: () => Promise<void>) => {
      state.msg = null;
      try { await fn(); } catch (e) { state.msg = { kind: 'err', text: say(e) }; }
    },
  };
  for (const k of ['pendingRecord', 'migrateKit', 'kit', 'kitConfirm', 'legacy', 'kitOnServer', 'msg']) {
    if (!(k in state)) state[k] = null;
    if (k in state && !(k === 'kitConfirm')) {
      Object.defineProperty(ctx, k, { get: () => state[k], enumerable: true });
    }
    ctx['set' + k[0]!.toUpperCase() + k.slice(1)] = (v: Any) => { state[k] = v; };
  }
  vm.createContext(ctx);
  await vm.runInContext(code(), ctx)();
  return scope;
}

async function ctxRun(ui: Any, s: Any) {
  try { await ui.finishMigration(); } catch (e) { s.msg = { kind: 'err', text: say(e) }; }
}

function migrating() {
  return { server: legacy() as Any, pendingRecord: mine() as Any, migrateKit: { key: 'KEY-ABCD', text: 'kit text', id: 'aaaaaaaaaaaaaaaa' } as Any, kit: null as Any, legacy: true as Any };
}

test('the approved Recovery Kit message is the one shown for recovery_kit_exists', () => {
  assert.equal(plain('recovery_kit_exists'), NOTICE);
});

test('Finish update tells the person when another device already finished with a different kit', async () => {
  const s: Any = migrating();
  s.server = other();
  const ui = await setup(s, []);
  await ctxRun(ui, s);
  assert.equal(s.msg.text, NOTICE);
  assert.equal(s.migrateKit, null);
  assert.equal(s.kit, null);
  assert.equal(s.pendingRecord, null);
  assert.equal(s.kitOnServer, 'yes');
});

test('Finish update shows the message on a 409 recovery_kit_exists, directly and after a retry', async () => {
  for (const saves of [
    [new ApiError(409, 'recovery_kit_exists')],
    [new ApiError(409, 'vault_version_conflict'), new ApiError(409, 'recovery_kit_exists')],
  ]) {
    const s: Any = migrating();
    s.afterConflict = other();
    const ui = await setup(s, saves);
    await ctxRun(ui, s);
    assert.equal(s.msg.text, NOTICE);
    assert.equal(s.migrateKit, null);
    assert.equal(s.kit, null);
    assert.equal(s.kitOnServer, 'yes');
  }
});

test('a version conflict retry keeps the stored kit and does not show the local kit as active', async () => {
  const s: Any = migrating();
  s.afterConflict = other();
  s.kit = { key: 'old', text: 'old' };
  const ui = await setup(s, [new ApiError(409, 'vault_version_conflict'), null]);
  await ctxRun(ui, s);
  assert.equal(s.msg.text, NOTICE);
  assert.equal(s.migrateKit, null);
  assert.equal(s.kit, null);
  assert.equal(s.server.slots.filter((x: Any) => x.kind === 'recovery').length, 1);
  assert.equal(s.server.slots.find((x: Any) => x.kind === 'recovery').id, 'bbbbbbbbbbbbbbbb');
});

test('Finish update still shows the local kit when the server stored it', async () => {
  const s: Any = migrating();
  const ui = await setup(s, [null]);
  await ctxRun(ui, s);
  assert.equal(s.msg.kind, 'ok');
  assert.equal(s.kit.key, 'KEY-ABCD');
});

test('saving a new kit on an open vault shows the message when another device saved one first', async () => {
  const current = () => ({ vaultVersion: 1, slots: [{ kind: 'webauthn_prf', credentialId: 'p' }] });
  for (const code of ['recovery_kit_exists', 'vault_version_conflict']) {
    const s: Any = { server: current(), afterConflict: other() };
    const ui = await setup(s, [new ApiError(409, code)]);
    await ui.createRecoveryKit();
    assert.equal(s.msg.text, NOTICE, code);
    assert.equal(s.kitOnServer, 'yes', code);
    assert.equal(s.kit, null, code);
    assert.equal(s.reads, 2, code);
  }
});

test('a version conflict re-reads the vault and keeps the existing error when the server has no kit', async () => {
  const s: Any = { server: { vaultVersion: 1, slots: [{ kind: 'webauthn_prf', credentialId: 'p' }] } };
  s.afterConflict = { vaultVersion: 2, slots: [{ kind: 'webauthn_prf', credentialId: 'p' }] };
  const ui = await setup(s, [new ApiError(409, 'vault_version_conflict')]);
  await ui.createRecoveryKit();
  assert.equal(s.reads, 2);
  assert.equal(s.kitOnServer, 'no');
  assert.equal(s.msg.kind, 'err');
  assert.equal(s.kit, null);
});
