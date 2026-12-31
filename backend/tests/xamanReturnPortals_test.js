'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ROOT = path.join(__dirname, '..', '..');
const read = (f) => fs.readFileSync(path.join(ROOT, f), 'utf8');

describe('Xaman return across portals', () => {
  it('account pending marker is the shared web key and stores no request secret', () => {
    const account = read('assets/verichar-account.js');
    assert.match(account, /verichar\.pendingXaman\.v1/);
    assert.match(account, /kind: p.kind, challengeId: p.challengeId/);
    assert.doesNotMatch(account, /localStorage\.setItem\(PENDING_XAMAN_KEY[^;]*requestSecret/);
  });

  it('vendor proof can resume in a new tab from the return URL and the HttpOnly cookie', () => {
    const vendor = read('web/vendor.html');
    const api = read('backend/src/deliveryApi.js');
    assert.match(vendor, /returned\.toLowerCase\(\)/);
    assert.doesNotMatch(vendor, /verichar-pending-xaman\.js/);
    assert.match(vendor, /p\.requestSecret \? \{ requestSecret: p\.requestSecret \} : \{\}/);
    assert.doesNotMatch(vendor, /remember\(\{ kind: 'proof', requestId: p\.requestId, requestSecret/);
    assert.match(api, /setProofResumeCookie/);
    assert.match(api, /readProofResumeCookie/);
    assert.match(api, /setXamanResumeCookie[(]request, response, 'vendorProof'/);
    assert.match(api, /verifyXamanResumeCookie[(]request, 'vendorProof'/);
  });

  it('vendor release-key signing keeps its pending request in sessionStorage', () => {
    const vendor = read('web/vendor.html');
    assert.match(vendor, /verichar\.vendorKeySign\.v1/);
    assert.match(vendor, /sessionStorage\.setItem\(KEY_SIGN/);
  });

  it('charity sign-in, delivery decision, and release key keep pending requests in sessionStorage', () => {
    const charity = read('web/charity.html');
    assert.match(charity, /sessionStorage\.setItem\(XAMAN_KEY/);
    assert.match(charity, /sessionStorage\.setItem\(DECISION_KEY/);
    assert.match(charity, /sessionStorage\.setItem\(CKEY_SIGN/);
    assert.match(charity, /resumeXaman/);
    assert.match(charity, /resumeDecision/);
  });

  it('donate keeps the pending gift in localStorage and resumes a signed return', () => {
    const donate = read('web/donate.html');
    assert.match(donate, /verichar\.donorGift\.v2/);
    assert.match(donate, /store\.set\(PENDING_KEY/);
    assert.match(donate, /finish\(p, \{ attempts: 4 \}\)/);
  });

  it('enterprise funds grants with Xaman and keeps only non-secret pending details', () => {
    const enterprise = read('web/enterprise.html');
    assert.match(enterprise, /id="tab-fund"/);
    assert.match(enterprise, /Open Xaman/);
    assert.match(enterprise, /returnPortal: 'enterprise'/);
    assert.match(enterprise, /\/v1\/enterprise\/needs\//);
    // The pending marker stores no request secret.
    const marker = enterprise.slice(enterprise.indexOf('function rememberPending'), enterprise.indexOf('function forgetPending'));
    assert.doesNotMatch(marker, /requestSecret/);
    assert.match(enterprise, /verichar\.enterpriseXaman\.v1/);
  });

  it('account still resumes a pending Xaman request and leaves other portal markers alone', () => {
    const account = read('assets/verichar-account.js');
    assert.match(account, /verichar\.pendingXaman\.v1/);
    assert.match(account, /another portal's pending request/);
  });

  it('a signed Xaman payload whose blob is not ready yet stays pending', () => {
    const src = read('backend/src/xamanSignIn.js');
    assert.match(src, /responseBody\.hex == null \|\| responseBody\.hex === ''/);
    assert.match(src, /return \{ state: 'pending', payloadResolved: true \}/);
  });

  it('mobile uses one shared signer and does not treat a first decline as final', () => {
    const session = read('mobile/src/auth/xamanSession.ts');
    const signer = read('mobile/src/flows/signer.tsx');
    assert.match(session, /Ask again/);
    assert.match(signer, /resolvePending\('boot'\)/);
    assert.match(read('mobile/src/auth/xaman.ts'), /'portal', 'account', 'proof', 'decision', 'key', 'link'/);
  });
});
