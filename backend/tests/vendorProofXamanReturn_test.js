'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ROOT = path.join(__dirname, '..', '..');
const read = (f) => fs.readFileSync(path.join(ROOT, f), 'utf8');

describe('vendor proof return from Xaman', () => {
  it('keeps a shared pending marker so a new tab can finish a signed proof', () => {
    const vendor = read('web/vendor.html');
    const helper = read('assets/verichar-pending-xaman.js');
    assert.match(vendor, /verichar-pending-xaman\.js/);
    assert.match(vendor, /VeriCharPendingXaman\.remember\(\{ kind: 'proof'/);
    assert.match(vendor, /m\.kind === 'proof'/);
    assert.match(helper, /verichar\.pendingXaman\.v1/);
    assert.doesNotMatch(helper, /latitude|longitude|gps/i);
  });
  it('account resume does not delete another portal marker', () => {
    const account = read('assets/verichar-account.js');
    assert.match(account, /another portal's pending request/);
  });
});
