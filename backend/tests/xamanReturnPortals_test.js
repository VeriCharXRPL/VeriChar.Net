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
    assert.match(api, /__Host-vc_xaman_proof/);
  });

  it('vendor release-key signing keeps its pending request in localStorage', () => {
    const vendor = read('web/vendor.html');
    assert.match(vendor, /verichar\.vendorKeySign\.v1/);
    assert.match(vendor, /localStorage\.setItem\(KEY_SIGN/);
  });

  it('charity sign-in, delivery decision, and release key keep pending requests in localStorage', () => {
    const charity = read('web/charity.html');
    assert.match(charity, /localStorage\.setItem\(XAMAN_KEY/);
    assert.match(charity, /localStorage\.setItem\(DECISION_KEY/);
    assert.match(charity, /localStorage\.setItem\(CKEY_SIGN/);
    assert.match(charity, /resumeXaman/);
    assert.match(charity, /resumeDecision/);
  });

  it('donate keeps the pending gift in localStorage and resumes a signed return', () => {
    const donate = read('web/donate.html');
    assert.match(donate, /verichar\.donorGift\.v1/);
    assert.match(donate, /store\.set\(PENDING_KEY/);
    assert.match(donate, /finish\(p, \{ attempts: 4 \}\)/);
  });

  it('enterprise has no Xaman signing flow', () => {
    const enterprise = read('web/enterprise.html');
    assert.doesNotMatch(enterprise, /xumm\.app|xaman\.app|Open Xaman/);
  });

  it('account still resumes a pending Xaman request and leaves other portal markers alone', () => {
    const account = read('assets/verichar-account.js');
    assert.match(account, /verichar\.pendingXaman\.v1/);
    assert.match(account, /another portal's pending request/);
  });

  it('a signed Xaman payload whose blob is not ready yet stays pending', () => {
    const src = read('backend/src/xamanSignIn.js');
    assert.match(src, /responseBody\.hex == null \|\| responseBody\.hex === ''/);
    assert.match(src, /return \{ state: 'pending' \}/);
  });

  it('mobile uses one shared signer and does not treat a first decline as final', () => {
    const session = read('mobile/src/auth/xamanSession.ts');
    const signer = read('mobile/src/flows/signer.tsx');
    assert.match(session, /Ask again/);
    assert.match(signer, /resolvePending\('boot'\)/);
    assert.match(read('mobile/src/auth/xaman.ts'), /'portal', 'account', 'proof', 'decision', 'key', 'link'/);
  });
});
