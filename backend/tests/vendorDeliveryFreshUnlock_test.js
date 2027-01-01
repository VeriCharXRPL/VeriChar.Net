'use strict';

// Server-side fresh-unlock enforcement for vendor delivery proofs (Brianne's rule: the vendor
// confirms EVERY delivery proof with a fresh fingerprint / Face ID or passcode). The vault unlock
// itself stays on the device (zero-knowledge vault, BIPA: no biometric ever leaves it); the server
// enforces the repo's existing step-up (a full account session that re-checked the passcode or a
// second factor within 5 minutes) and now spends it SINGLE USE on each proof. The API contract
// (missing / stale / replayed / other account / valid) runs in tests/helpers/deliveryApiSuite.js.

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');

const ROOT = path.join(__dirname, '..', '..');
const read = (f) => fs.readFileSync(repoFile(f), 'utf8');
const vendor = read('vendor.html');
const deliveryApi = read('backend/src/deliveryApi.js');
const fnSource = (src, name) => {
  const start = src.indexOf('function ' + name + '(');
  assert.ok(start >= 0, name + ' exists');
  let depth = 0;
  for (let i = src.indexOf(') {', start) + 2; i < src.length; i += 1) {
    if (src[i] === '{') depth += 1;
    if (src[i] === '}') { depth -= 1; if (depth === 0) return src.slice(start, i + 1); }
  }
  throw new Error('unbalanced ' + name);
};
const signProofHandler = () => {
  const start = vendor.indexOf("$('#signProof').addEventListener('click'");
  assert.ok(start >= 0);
  return vendor.slice(start, vendor.indexOf('const readSign', start));
};

describe('account security store: consumeStepUp (single use, memory)', () => {
  const T = '2026-12-17T18:00:00.000Z';
  async function storeWith(steppedUpAt) {
    const store = createMemoryAccountSecurityStore();
    await store.createSession({ tokenHash: 'a'.repeat(64), accountId: 'acct-1', passcodeOk: true, secondFactorOk: true, expiresAt: Date.parse(T) + 60_000 });
    if (steppedUpAt) await store.updateSession('a'.repeat(64), { steppedUpAt });
    return store;
  }
  it('spends a fresh check exactly once and clears it', async () => {
    const store = await storeWith(Date.parse(T));
    assert.equal(await store.consumeStepUp('a'.repeat(64), T), true);
    assert.equal((await store.getSession('a'.repeat(64))).steppedUpAt, null);
    assert.equal(await store.consumeStepUp('a'.repeat(64), T), false, 'replay');
  });
  it('only the caller holding that exact check wins (a newer check is not spent by an older read)', async () => {
    const store = await storeWith(Date.parse(T));
    assert.equal(await store.consumeStepUp('a'.repeat(64), '2026-12-17T17:59:00.000Z'), false);
    assert.equal((await store.getSession('a'.repeat(64))).steppedUpAt, T);
  });
  it('parallel spends: exactly one wins', async () => {
    const store = await storeWith(Date.parse(T));
    const got = await Promise.all([1, 2, 3, 4].map(() => store.consumeStepUp('a'.repeat(64), T)));
    assert.deepEqual(got.filter(Boolean).length, 1);
  });
  it('refuses no check, an unknown session, and a revoked session', async () => {
    const none = await storeWith(null);
    assert.equal(await none.consumeStepUp('a'.repeat(64), T), false);
    assert.equal(await none.consumeStepUp('a'.repeat(64), null), false);
    const store = await storeWith(Date.parse(T));
    assert.equal(await store.consumeStepUp('b'.repeat(64), T), false);
    await store.revokeSession('a'.repeat(64), Date.parse(T));
    assert.equal(await store.consumeStepUp('a'.repeat(64), T), false);
  });
});

describe('deliveryApi: vendor proof start is gated server-side', () => {
  it('requires a fresh FULL vendor session bound to the escrow Destination, spent right before the proof is stored', () => {
    const start = fnSource(deliveryApi, 'handleProofStart');
    assert.match(start, /vendorStepUp\(request, response, escrow\.destination, escrowId\)/);
    const spend = start.indexOf('spendVendorStepUp(response, gate)');
    assert.ok(spend > 0 && spend < start.indexOf('deliveryStore.createProof('), 'spent before the proof is stored');
    assert.match(fnSource(deliveryApi, 'vendorStepUp'), /role: 'vendor', address, fresh: true/);
  });
  it('fails closed when an enforcing gate cannot spend a check', () => {
    assert.match(fnSource(deliveryApi, 'spendVendorStepUp'), /typeof accountGate\.consumeStepUp !== 'function'[\s\S]*account_security_unavailable/);
  });
});

describe('vendor.html: every delivery proof carries a fresh server-side check', () => {
  it('the fresh vault unlock also re-checks on the server (passcode, or a 2-step code after Face ID / fingerprint)', () => {
    const f = fnSource(vendor, 'freshVaultUnlock');
    assert.match(f, /lockVault\(null, \{ quiet: true \}\)/, 'an earlier unlock is never reused');
    assert.match(f, /how === 'passcode'[\s\S]*passcodeRecheck\(passcode, grant\)/);
    assert.match(f, /stepUpFresh\(\)[\s\S]*reCheck\(box/);
  });
  it('only the HKDF authVerifier is sent; never the passcode, a key, or biometric data', () => {
    const r = fnSource(vendor, 'passcodeRecheck');
    assert.match(r, /Vault\.deriveSecrets\(passcode, k\.body\.kdf\)/);
    assert.match(r, /acctPost\('\/v1\/account\/passcode\/verify', \{ authVerifier, \.\.\.\(grant \? \{ grant \} : \{\}\) \}\)/);
    const body = /const sendProof = \(\) => api\([^\n]*body: (\{[^\n]*\}) \}\);/.exec(signProofHandler());
    assert.ok(body, 'the proof body');
    assert.equal(body[1], '{ evidence, deliveredAt: when.toISOString(), location: locationBody }', 'no passcode, key, PRF output or biometric data in the proof');
  });
  it('the proof is sent with the account session and handles 403 step_up_required with one re-check', () => {
    assert.match(fnSource(vendor, 'api'), /credentials: 'include'/);
    assert.match(fnSource(vendor, 'api'), /x-verichar-csrf/);
    const h = signProofHandler();
    assert.ok(h.indexOf('freshVaultUnlock(gift.escrow && gift.escrow.id)') < h.indexOf("/proofs"), 'unlock before sending');
    assert.match(h, /step_up_required[\s\S]*reCheck\(\$\('#proofStep'\), ERRORS\.step_up_required, \{ action: 'proof_submit', resourceId: gift\.escrow\.id \}\)/);
    assert.match(vendor, /\n\s+step_up_required: '/);
  });
  it('every inline script still parses', () => {
    const scripts = [...vendor.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map((m) => m[1]).filter((s) => s.trim() && !/^\s*\{/.test(s));
    assert.ok(scripts.length > 0);
    for (const s of scripts) assert.doesNotThrow(() => new vm.Script(s));
  });
});
