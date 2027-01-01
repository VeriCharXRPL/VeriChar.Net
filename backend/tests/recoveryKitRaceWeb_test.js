'use strict';

// Website: the device that loses a Recovery Kit race is told that the stored kit was kept.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { createHash } = require('node:crypto');

const ROOT = path.join(__dirname, '..', '..');
const src = fs.readFileSync(path.join(ROOT, 'assets', 'verichar-account.js'), 'utf8');
const NOTICE = 'This vault already has a Vault Recovery Kit. The saved kit was kept.';

function between(start, end) {
  const a = src.indexOf(start);
  const b = src.indexOf(end, a + start.length);
  assert.ok(a >= 0 && b > a, start);
  return src.slice(a, b);
}

const A = 'aaaaaaaaaaaaaaaa';
const B = 'bbbbbbbbbbbbbbbb';
const mine = () => ({ vaultVersion: 2, slots: [{ kind: 'passcode' }, { kind: 'webauthn_prf', credentialId: 'p', rpId: 'verichar.net' }, { kind: 'recovery', id: A }] });
const other = () => ({ vaultVersion: 2, slots: [{ kind: 'webauthn_prf', credentialId: 'p', rpId: 'verichar.net' }, { kind: 'recovery', id: B }] });
const empty = () => ({ vaultVersion: 1, slots: [{ kind: 'webauthn_prf', credentialId: 'p', rpId: 'verichar.net' }] });
const ok = (body) => ({ ok: true, status: 200, body });
const fail = (status, error) => ({ ok: false, status, body: error ? { error } : null });

function setup({ record = mine(), migrating = true, server = other(), gets = [], puts = [] } = {}) {
  const state = { unlocked: { record, dek: new Uint8Array(32), payload: {} }, server, messages: [], downloads: [], generated: 0, refreshed: 0, els: {}, handlers: {} };
  const $ = (id) => (state.els[id] || (state.els[id] = { hidden: false, textContent: '', value: 'ABCD', addEventListener: (ev, fn) => { state.handlers[id] = fn; } }));
  const ctx = {
    $, RP_ID: 'verichar.net', structuredClone,
    vaultSession: { get: () => state.unlocked },
    status: { account: { id: 'acct', role: 'vendor' }, vault: { vaultVersion: 1 } },
    accountId: () => 'acct',
    show: (id, on) => { $(id).hidden = !on; },
    say: (id, kind, text) => { state.messages.push({ id, kind, text }); },
    downloadText: (text, name) => { state.downloads.push(name); },
    refresh: async () => { state.refreshed += 1; },
    api: async () => (gets.length ? gets.shift() : ok({ vault: structuredClone(state.server), vaultVersion: state.server.vaultVersion })),
    Vault: {
      fetchProtectedVault: require('../src/keyVault').fetchProtectedVault,
      removePasscodeSlot: async (r, o) => ({ ...structuredClone(r), vaultVersion: o.targetVersion, slots: r.slots.filter((s) => s.kind !== 'passcode') }),
      addRecoverySlot: async (r) => {
        state.generated += 1;
        return { record: { ...structuredClone(r), vaultVersion: r.vaultVersion + 1, slots: [...r.slots, { kind: 'recovery', id: A }] }, recoveryKey: 'KEY-ABCD', recoveryId: A };
      },
      formatRecoveryKitText: () => 'kit text',
    },
    putVaultResult: async (r) => {
      const out = puts.shift();
      if (out && !out.ok) return out;
      state.server = structuredClone(r);
      return ok({});
    },
    Blob: global.Blob, URL: { createObjectURL: () => 'blob:kit', revokeObjectURL: () => {} },
    document: { body: { appendChild() {} }, createElement: () => ({ click() { state.downloads.push('click'); }, remove() {} }) },
    setTimeout: () => 0,
  };
  vm.createContext(ctx);
  vm.runInContext([
    between('  const ERRORS = {', '  const CONTACT_ERRORS = {'),
    between('  const errText = ', '\n'),
    between("  const hasPasscodeSlot = ", '\n'),
    between("  const hasPrfSlot = ", '\n'),
    between("  const hasRecoverySlot = ", '\n'),
    "let setup = null; let migrate = null;",
    between("  const confirmedLast4 = ", '\n'),
    between('  async function protectedVaultRead() {', '  async function putVaultResult('),
    between('  async function putVault(', "  $('#vaultLock')"),
    between('  function renderMigrate() {', "  if ($('#vaultMigratePasskeyBtn'))"),
    between('  function mergeMigrationSlots(', "  if ($('#vaultMigrateFinishBtn'))"),
    between("  if ($('#recoveryKitBtn'))", "  if ($('#recoveryUnlockBtn'))"),
    migrating ? "migrate = { kitKey: 'KEY-ABCD', kitText: 'kit text', kitId: '" + A + "', kitConfirmed: true, serverVersion: 1 };" : '',
    'this.ui = { finishMigration, renderMigrate, errText, state: () => migrate };',
  ].join('\n'), ctx);
  return { state, ui: ctx.ui, $ };
}

test('web maps recovery_kit_exists to the approved message', () => {
  const { ui } = setup();
  assert.equal(ui.errText({ error: 'recovery_kit_exists' }, 409), NOTICE);
});

test('web Finish update shows the approved message on 409 recovery_kit_exists and clears the unsaved kit', async () => {
  const { state, ui, $ } = setup({ puts: [fail(409, 'recovery_kit_exists')] });
  $('#vaultMigrateKitKey').textContent = 'KEY-ABCD';
  assert.equal(await ui.finishMigration(), false);
  assert.equal(state.messages.at(-1).text, NOTICE);
  assert.equal($('#vaultMigrateKitKey').textContent, '');
  assert.deepEqual(state.downloads, []);
});

test('web retry after a version conflict keeps the stored kit and does not download the local one', async () => {
  const { state, ui, $ } = setup({ puts: [fail(409, 'vault_version_conflict')] });
  $('#vaultMigrateKitKey').textContent = 'KEY-ABCD';
  assert.equal(await ui.finishMigration(), true);
  assert.equal(state.messages.at(-1).text, NOTICE);
  assert.equal($('#vaultMigrateKitKey').textContent, '');
  assert.deepEqual(state.downloads, []);
  assert.equal(state.server.slots.find((s) => s.kind === 'recovery').id, B);
});

test('web Finish update downloads the kit when the server stored that kit', async () => {
  const { state, ui } = setup({ server: mine() });
  assert.equal(await ui.finishMigration(), true);
  assert.equal(state.messages.at(-1).kind, 'ok');
  assert.equal(state.downloads.length, 1);
});

test('a failed web re-check shows the existing error and does not refresh into the sign-in view', async () => {
  for (const response of [fail(0, null), fail(503, null), fail(403, 'passkey_step_up_required'), ok({})]) {
    const { state, ui } = setup({ record: empty(), migrating: false, gets: [response] });
    await state.handlers['#recoveryKitBtn']();
    assert.equal(state.refreshed, 0);
    assert.equal(state.generated, 0);
    assert.equal(state.messages.at(-1).kind, 'err');
    assert.equal(state.messages.at(-1).text, ui.errText(response.body, response.status));
  }
});

test('web Download Recovery Kit stops with the approved message when the server already has a kit', async () => {
  const { state } = setup({ record: empty(), migrating: false });
  await state.handlers['#recoveryKitBtn']();
  assert.equal(state.messages.at(-1).text, NOTICE);
  assert.equal(state.generated, 0);
  assert.equal(state.els['#recoveryKitBtn'].hidden, true);
  assert.equal(state.refreshed, 0);
});

test('web hides and refuses the general Download Recovery Kit button during a legacy update', async () => {
  const legacy = { vaultVersion: 1, slots: [{ kind: 'passcode' }, { kind: 'webauthn_prf', credentialId: 'p', rpId: 'verichar.net' }] };
  const { state, ui, $ } = setup({ record: legacy, migrating: false, server: legacy });
  ui.renderMigrate();
  assert.equal($('#recoveryKitBtn').hidden, true);
  await state.handlers['#recoveryKitBtn']();
  assert.equal(state.generated, 0);
  assert.deepEqual(state.downloads, []);
  assert.match(src, /show\('#recoveryKitBtn', !donorNoVault && !legacyOpen && s\.vault\.present === true && s\.vault\.hasRecoveryKit === false\)/);
});

test('account page pins the current account script', () => {
  const html = fs.readFileSync(path.join(ROOT, 'web', 'account.html'), 'utf8');
  const hash = createHash('sha384').update(fs.readFileSync(path.join(ROOT, 'assets', 'verichar-account.js'))).digest('base64');
  assert.ok(html.includes('<script src="/assets/verichar-account.js" integrity="sha384-' + hash + '"'));
});
