import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import vm from 'node:vm';
import ts from 'typescript';
import Vault from '../src/crypto/shared/keyVault.js';
import { lockVault, openVaultPayload, openVaultPublicReleaseKey, setOpen } from '../src/crypto/vault.ts';
import { createApiClient, type FetchLike } from '../src/api/client.ts';
import { loadRuntimeConfig } from '../src/config/runtimeConfig.ts';
import { buildDeliveryDetailsJson, parseDeliveryDetailsImportJson } from '../src/shared/vendorJson.ts';
import { AMOUNT_PENDING, amountView, settlement } from '../src/ui/money.ts';
import { outcomeCopy } from '../src/auth/xamanSession.ts';
import { evidenceProblem } from '../src/security/evidence.ts';
import { sha256Hex } from '../src/security/proofHash.ts';
import { GOOD_ENV, LOCATION, TOKEN, UUID_A } from './helpers.ts';

type Any = any; // eslint-disable-line @typescript-eslint/no-explicit-any
const root = join(import.meta.dirname, '..');
const VENDOR = 'src/screens/vendor/VendorOrders.tsx';
const PROOF = 'src/screens/vendor/ProofWorkspace.tsx';

function extract(file: string, name: string): string {
  const text = readFileSync(join(root, file), 'utf8');
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  let found = '';
  const visit = (n: ts.Node) => {
    if (ts.isVariableDeclaration(n) && n.name.getText(sf) === name && n.initializer) found = '(' + n.initializer.getText(sf) + ')';
    else if (ts.isFunctionDeclaration(n) && n.name?.text === name) found = '(function ' + name + text.slice(n.name.end, n.end) + ')';
    else if (name === 'useXamanRecovered' && ts.isCallExpression(n) && n.expression.getText(sf) === name) found = '(' + n.arguments[0]!.getText(sf) + ')';
    else if (name === 'finish' && ts.isPropertyAssignment(n) && n.name.getText(sf) === 'finish' && text.slice(n.getStart(sf), n.end).includes('switch (rec.kind)')) found = '(' + n.initializer.getText(sf) + ')';
    ts.forEachChild(n, visit);
  };
  visit(sf);
  assert.ok(found, file + ': ' + name);
  return found;
}

function run(file: string, name: string, context: Record<string, Any>): Any {
  const js = ts.transpileModule('scope.__result = ' + extract(file, name), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  }).outputText;
  const scope: Any = new Proxy(context, {
    has: () => true,
    get: (target, key) => key === Symbol.unscopables ? undefined : key in target ? target[key as string] : (globalThis as Any)[key],
    set: (target, key, value) => { target[key as string] = value; return true; },
  });
  context.scope = scope;
  vm.runInNewContext('with (scope) {' + js + '}', { scope, console, TextEncoder });
  return context.__result;
}

function makeClient() {
  const calls: { url: string; body: Any }[] = [];
  const fetchImpl: FetchLike = async (url, init) => {
    calls.push({ url, body: init.body ? JSON.parse(init.body) : null });
    return { status: 201, text: async () => JSON.stringify({
      network: 'testnet', requestId: UUID_A, requestSecret: 'a'.repeat(64),
      xaman: { signUrl: 'https://xumm.app/sign/test' }, expiresAt: new Date(Date.now() + 60000).toISOString(),
    }) };
  };
  const client = createApiClient({
    config: loadRuntimeConfig(GOOD_ENV), fetchImpl,
    getAccountToken: () => TOKEN, getPortalToken: () => null, getRole: () => 'vendor',
  });
  return { client, calls };
}

test('vendor release key: sends only current public vault keys and signs through the shared signer', async () => {
  const made = await Vault.createVault({ passcode: 'correct horse 42', accountId: 'acct-vendor-release' });
  const keyId = made.record.publicKeys.keyId;
  const { client, calls } = makeClient();
  let signed: Any = null;
  const messages: Any[] = [];
  try {
    assert.equal(openVaultPublicReleaseKey(), null);
    setOpen(made.payload, keyId, new Date(Date.now() + 600_000).toISOString());
    const pub = openVaultPublicReleaseKey()!;
    const expected = Vault.releaseKeyFor(made.payload, keyId);
    assert.deepEqual(pub.publicKeyJwk, expected.publicKeyJwk);
    assert.equal(pub.mlKemPublicKey, expected.mlKemPublicKey);

    const start = run(VENDOR, 'startReleaseKeyRegistration', {
      needView: { need: { id: UUID_A } }, openVaultPayload, openVaultPublicReleaseKey,
      setNeedBusy() {}, setNeedMsg: (m: Any) => messages.push(m),
      api: client, findOrder: async () => {}, outcomeCopy, say: (e: unknown) => String(e),
      signer: { sign: async (input: Any) => { signed = input; await input.start(); return { state: 'deferred' }; } },
    });
    await start();
    assert.ok(signed, JSON.stringify(messages));
    assert.equal(signed.kind, 'key');
    assert.deepEqual({ ...signed.ctx }, { screen: 'vendor-orders', id: UUID_A });
    assert.deepEqual(calls[0]!.body, {
      role: 'vendor', publicKeyJwk: expected.publicKeyJwk, mlKemPublicKey: expected.mlKemPublicKey,
      keyProtection: 'zk_vault', via: 'xaman', client: 'mobile',
    });
    const backend = readFileSync(join(root, '..', 'backend/src/donorApi.js'), 'utf8');
    const allowed = JSON.parse(backend.match(/const XAMAN_KEY_FIELDS = (\[[^\]]+\])/)![1]!.replace(/'/g, '"')) as string[];
    assert.ok(Object.keys(calls[0]!.body).every((k) => allowed.includes(k)));

    const finish = run('src/flows/signer.tsx', 'finish', { api: client });
    await finish({ kind: 'key', requestId: UUID_A, requestSecret: 'a'.repeat(64) });
    assert.ok(calls[1]!.url.endsWith('/v1/custody/release-key-requests/' + UUID_A + '/finish'));

    const opened: string[] = [];
    const recovered = run(VENDOR, 'useXamanRecovered', {
      findOrder: async (id: string) => { opened.push(id); },
      setNeedMsg: (m: Any) => messages.push(m), outcomeCopy,
    });
    assert.equal(await recovered({ request: { kind: 'key', ctx: { screen: 'vendor-orders', id: UUID_A } }, result: {} }), true);
    assert.deepEqual(opened, [UUID_A]);
    assert.equal(messages.at(-1).text, 'Release key registered for this order.');
  } finally {
    lockVault();
  }
  assert.equal(openVaultPublicReleaseKey(), null);
});


test('vendor payout check: reports the escrow status returned by the server', async () => {
  for (const [status, text] of [
    ['released', 'Paid to you.'],
    ['refunded', 'Returned to the donor.'],
    ['funded', 'Status checked. Still waiting for release.'],
  ]) {
    let message: Any = null;
    const check = run(VENDOR, 'checkPayoutStatus', {
      api: { checkEscrow: async () => ({ escrow: { id: UUID_A, status }, changed: status !== 'funded' }) },
      setNeedBusy() {}, setNeedMsg: (m: Any) => { message = m; },
      needView: { need: { id: UUID_A } },
      findOrder: async () => { message = null; },
      load: async () => {}, say: String,
    });
    await check(UUID_A);
    assert.equal(message?.text, text);
  }
});

test('vendor numbers: paid amount is the released payout total, never the invoice total', () => {
  const payoutReleasedTotal = run(VENDOR, 'payoutReleasedTotal', {});
  const payout = run(VENDOR, 'payoutAmount', {
    payoutReleasedUsd: run(VENDOR, 'payoutReleasedUsd', {}),
    payoutReleasedTotal,
  });
  const analytics = { releasedPayouts: { count: 1, totalDrops: '100000000', totalXrp: '100' } };
  const gift = { release: { state: 'released' }, gift: { escrowId: 'e1', amountDrops: '100000000' }, need: { id: UUID_A, amountUsd: '250.00', currency: 'XRP' } };
  assert.equal(payout(analytics, [gift]), '100 XRP');
  assert.equal(payout(analytics, []), '100 XRP');
  assert.equal(payout(analytics, [{ ...gift, need: { ...gift.need, amountUsd: null } }]), '100 XRP');
  assert.equal(payout({ releasedPayouts: { count: 0, totalDrops: '0', totalXrp: '0' } }), '0 XRP');
  assert.equal(payout({ releasedPayouts: { count: 2, totalDrops: '120000001', totalXrp: '120.000001' } }), '120.000001 XRP');
  assert.equal(payout({ releasedPayouts: { ...analytics.releasedPayouts, totalUsd: null } }), '100 XRP');
  assert.equal(payout({ releasedPayouts: { ...analytics.releasedPayouts, totalUsd: '99.50' } }), '$99.50');
});

test('vendor stages: labels match the web vendor stages exactly', () => {
  const web = readFileSync(join(root, '..', 'web', 'vendor.html'), 'utf8');
  const line = web.match(/const STAGE_LABEL = (\{.*\});/);
  assert.ok(line);
  const expected = vm.runInNewContext('(' + line[1] + ')');
  assert.deepEqual({ ...run(VENDOR, 'STAGE_LABEL', {}) }, { ...expected });
  const src = readFileSync(join(root, VENDOR), 'utf8');
  assert.ok(src.includes('>Orders delivered</Text>'));
  assert.ok(src.includes('>Avg. time to payout</Text>'));
});

test('delivery details import: rejects a different order and keeps an older delivery date', async () => {
  const other = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
  const file = (needId: string) => buildDeliveryDetailsJson({
    needId, deliveredAt: '2026-11-01T08:30:00.000Z', where: 'Front desk', note: 'Left here', files: [],
  });
  assert.equal(parseDeliveryDetailsImportJson(file(UUID_A.toUpperCase()), UUID_A).ok, true);
  assert.deepEqual(parseDeliveryDetailsImportJson(file(other), UUID_A), { ok: false, error: 'Invalid needId in delivery details.' });

  for (const id of [other, UUID_A]) {
    const state: Any = {};
    const load = run(PROOF, 'importDetailsJson', {
      needId: UUID_A, parseDeliveryDetailsImportJson,
      pickJsonTextFile: async () => ({ ok: true, name: 'details.json', text: file(id) }),
      setMsg: (m: Any) => { state.msg = m; },
      setDeliveredWhere: (v: string) => { state.where = v; },
      setDeliveredNote: (v: string) => { state.note = v; },
      setImportedDeliveredAt: (v: string) => { state.imported = v; },
    });
    await load();
    if (id === other) {
      assert.equal(state.msg.kind, 'err');
      assert.equal(state.where, undefined);
    } else {
      assert.equal(state.imported, '2026-11-01T08:30:00.000Z');
      const current = run(PROOF, 'currentDeliveredIso', { importedDeliveredAt: state.imported, deliveryBase: new Date().toISOString(), daysAgo: 0 });
      assert.equal(current(), '2026-11-01T08:30:00.000Z');
    }
  }
});

test('delivery proof: submitting uses the current details fingerprint in place of any earlier one', async () => {
  const base = [{ kind: 'invoice' as const, sha256: 'a'.repeat(64) }, { kind: 'receipt' as const, sha256: 'b'.repeat(64) }];
  const hashes: string[] = [];
  for (const note of ['First note', 'Changed note', '']) {
    const detailsJson = buildDeliveryDetailsJson({ needId: UUID_A, deliveredAt: '2026-12-20T10:00:00.000Z', note, files: base });
    let submitted: Any = null;
    const messages: unknown[] = [];
    const send = run(PROOF, 'send', {
      gift: { gift: { escrowId: UUID_A } }, problem: null, consentAt: 'now', photoMeta: {}, fix: {},
      setBusy() {}, setMsg: (m: unknown) => messages.push(m), clearPrivate() {}, onSent() {}, say: (e: unknown) => String(e),
      currentDeliveredIso: () => '2026-12-20T10:00:00.000Z',
      hasDeliveryDetails: Boolean(note), detailsJson, sha256Hex, items: base, evidenceProblem,
      buildLocationBlock: () => LOCATION,
      signer: { confirmItsYou: async () => true, sign: async (input: Any) => { await input.start(); return { state: 'done' }; } },
      api: { submitProof: async (_id: string, p: Any) => { submitted = p; return { requestId: UUID_A, requestSecret: 'a', xaman: null, expiresAt: '' }; } },
    });
    await send();
    assert.ok(submitted, JSON.stringify(messages));
    const notes = submitted.evidence.filter((e: Any) => e.kind === 'signed_delivery_note');
    if (note) {
      assert.equal(notes.length, 1);
      assert.equal(notes[0].sha256, await sha256Hex(new TextEncoder().encode(detailsJson)));
      hashes.push(notes[0].sha256);
    } else assert.equal(notes.length, 0);
  }
  assert.notEqual(hashes[0], hashes[1]);
});
