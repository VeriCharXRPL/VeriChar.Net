import test from 'node:test';
import assert from 'node:assert/strict';
import { ApiError } from '../src/api/client.ts';
import { createXamanSession, outcomeCopy, type PendingRequest } from '../src/auth/xamanSession.ts';
import { UUID_A, UUID_B } from './helpers.ts';
import { plain } from '../src/ui/copy.ts';

const SIGN = 'https://xumm.app/sign/' + UUID_B;
const NATIVE_SIGN = 'xumm://xumm.app/sign/' + UUID_B;
function harness(finish: () => Promise<{ pending: true } | { pending: false; [k: string]: unknown }>) {
  let stored: PendingRequest | null = null; const opened: string[] = []; let finishes = 0;
  const s = createXamanSession({ save: async (r) => { stored = r; }, load: async () => stored, clear: async () => { stored = null; }, openUrl: async (u) => { opened.push(u); }, finish: async () => { finishes++; return finish(); } });
  const rec: PendingRequest = { kind: 'proof', requestId: UUID_A, requestSecret: 'a'.repeat(64), expiresAt: new Date(Date.now() + 300_000).toISOString(), ctx: { screen: 'vendor-proof', id: UUID_B } };
  return { s, rec, opened, get stored() { return stored; }, get finishes() { return finishes; } };
}

test('start persists BEFORE opening, and only opens an allowlisted Xaman URL', async () => {
  const h = harness(async () => ({ pending: true }));
  await assert.rejects(() => h.s.start(h.rec, 'https://evil.example/sign/' + UUID_B), /xaman_sign_url_refused/);
  assert.equal(h.opened.length, 0);
  await assert.rejects(() => h.s.start(h.rec, null), { code: 'xaman_busy' });
  await h.s.start(h.rec, SIGN);
  assert.deepEqual(h.opened, [NATIVE_SIGN]); assert.equal(h.stored?.requestId, UUID_A);
  assert.ok(!JSON.stringify(h.stored).match(/latitude|photoMetadata|acceptedAt|vcas_|vcs_/));
});
test('AppState resume resolves without any link (mandatory path); done clears the record', async () => {
  const h = harness(async () => ({ pending: false, proof: { status: 'pending' } }));
  await h.s.start(h.rec, SIGN);
  const o = await h.s.resolvePending('appstate');
  assert.equal(o.state, 'done'); assert.equal(h.stored, null);
});
test('single-flight: link + AppState together make exactly one finish call (T-9)', async () => {
  let release!: () => void; const gate = new Promise<void>((r) => { release = r; });
  const h = harness(async () => { await gate; return { pending: false, ok: true }; });
  await h.s.start(h.rec, SIGN);
  const a = h.s.resolvePending('link', 'verichar://xaman/return?k=proof&r=' + UUID_A);
  const b = h.s.resolvePending('appstate');
  release();
  assert.deepEqual([(await a).state, (await b).state], ['done', 'done']);
  assert.equal(h.finishes, 1);
});
test('hostile / foreign links never trigger a finish and keep the pending request (T-8)', async () => {
  const h = harness(async () => ({ pending: false }));
  await h.s.start(h.rec, SIGN);
  for (const u of ['verichar://xaman/return?k=proof&r=' + UUID_B, 'verichar://xaman/return?k=decision&r=' + UUID_A, 'verichar://xaman/return?k=evil&r=x', 'verichar://xaman/return?k=proof&r=' + UUID_A + '&next=https://evil']) {
    assert.equal((await h.s.resolvePending('link', u)).state, 'foreign_link');
  }
  assert.equal(h.finishes, 0); assert.equal(h.stored?.requestId, UUID_A);
});
test('outcome mapping: pending, rejected, expired, used, step-up (record kept for the SAME retry)', async () => {
  const cases: [unknown, string, boolean][] = [
    [{ pending: true }, 'pending', true],
    [new ApiError(401, 'xaman_rejected'), 'rejected', false],
    [new ApiError(401, 'wallet_proof_failed'), 'rejected', false],
    [new ApiError(401, 'account_session_required'), 'error', true],
    [new ApiError(409, 'signature_rejected'), 'rejected', false],
    [new ApiError(410, 'signature_request_expired'), 'expired', false],
    [new ApiError(409, 'signature_request_used'), 'done', false],
    [new ApiError(403, 'step_up_required'), 'step_up', true],
    [new ApiError(429, 'xaman_busy'), 'busy', true],
  ];
  for (const [res, state, kept] of cases) {
    const h = harness(async () => { if (res instanceof Error) throw res; return res as { pending: true }; });
    await h.s.start(h.rec, SIGN);
    const o = await h.s.resolvePending('manual');
    assert.equal(o.state, state, String((res as ApiError).code ?? 'pending'));
    assert.equal(h.stored !== null, kept);
    assert.ok(!/_/.test(outcomeCopy(o)), 'plain copy, never a raw code');
  }
});
test('a local expiry still asks the server, because an opened Xaman request can still be signed', async () => {
  const h = harness(async () => ({ pending: false, linked: true }));
  await h.s.start({ ...h.rec, expiresAt: new Date(Date.now() - 1000).toISOString() }, SIGN);
  assert.equal((await h.s.resolvePending('appstate')).state, 'done'); assert.equal(h.finishes, 1); assert.equal(h.stored, null);
});

test('a signed request that first looks declined is finished on retry, and a session 401 is not called cancelled', async () => {
  let n = 0;
  const h = harness(async () => {
    n++;
    if (n === 1) throw new ApiError(409, 'signature_declined');
    return { pending: false, linked: true };
  });
  await h.s.start(h.rec, SIGN);
  const o = await h.s.resolvePending('appstate');
  assert.equal(o.state, 'done');
  assert.equal(h.stored, null);
  assert.ok(h.finishes >= 2);

  const s401 = harness(async () => { throw new ApiError(401, 'account_session_required'); });
  await s401.s.start(s401.rec, SIGN);
  const bad = await s401.s.resolvePending('appstate');
  assert.equal(bad.state, 'error');
  assert.equal(bad.state === 'error' ? bad.code : '', 'account_session_required');
  assert.equal(s401.stored?.requestId, UUID_A);
});

test('hardening: wrong_network, wrong_wallet, and escrow_tx_failed clear rejected requests with plain copy', async () => {
  for (const code of ['wrong_network', 'wrong_wallet', 'grant_wrong_owner', 'donor_account_mismatch', 'escrow_tx_failed']) {
    let saved: PendingRequest | null = {
      kind: 'gift',
      requestId: '11111111-2222-4333-8444-555555555555',
      requestSecret: 'a'.repeat(64),
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
      ctx: { screen: 'donor-needs', id: 'n1' },
    };
    const s = createXamanSession({
      save: async (r) => { saved = r; },
      load: async () => saved,
      clear: async () => { saved = null; },
      openUrl: async () => {},
      finish: async () => { throw new ApiError(409, code); },
    });
    const out = await s.resolvePending('manual');
    assert.deepEqual(out, { state: 'error', code, cleared: true });
    assert.equal(saved, null);
    assert.notEqual(outcomeCopy(out), 'Something went wrong. Nothing was sent. Try again.');
  }
});

test('donor_account_mismatch uses the existing wrong_wallet message in mobile outcome and plain copy', () => {
  const expected = 'Please approve in Xaman using the account linked to this order.';
  assert.equal(outcomeCopy({ state: 'error', code: 'wrong_wallet' }), expected);
  assert.equal(outcomeCopy({ state: 'error', code: 'donor_account_mismatch' }), expected);
  assert.equal(plain('wrong_wallet'), expected);
  assert.equal(plain('donor_account_mismatch'), expected);
});
