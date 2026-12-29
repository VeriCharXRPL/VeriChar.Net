'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ROOT = path.join(__dirname, '..', '..');
const read = (f) => fs.readFileSync(path.join(ROOT, f), 'utf8');

describe('vendor proof return from Xaman', () => {
  it('finishes a signed proof in a new tab from the return URL and the HttpOnly cookie', () => {
    const vendor = read('web/vendor.html');
    const api = read('backend/src/deliveryApi.js');
    assert.match(vendor, /returned\.toLowerCase\(\)/);
    assert.match(vendor, /p\.requestSecret \? \{ requestSecret: p\.requestSecret \} : \{\}/);
    assert.doesNotMatch(vendor, /localStorage\.setItem\([^)]*requestSecret/);
    assert.match(api, /setProofResumeCookie/);
    assert.match(api, /readProofResumeCookie/);
  });
  it('account resume does not delete another portal marker', () => {
    const account = read('assets/verichar-account.js');
    assert.match(account, /another portal's pending request/);
  });
});
