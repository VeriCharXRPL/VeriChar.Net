'use strict';

// The charity and vendor pages finish Xaman requests after returning from the Xaman app
// using an HttpOnly resume cookie, so the request secret is never kept in browser storage.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { setXamanResumeCookie, readXamanResumeCookie } = require('../src/xamanResumeCookie');

const ROOT = path.join(__dirname, '..', '..');
const read = (f) => fs.readFileSync(path.join(ROOT, f), 'utf8');
const ID = '0b6f3c1e-6a7d-4c55-9d0e-2f1a3b4c5d6e';
const SECRET = 'a'.repeat(64);

function fakeResponse() {
  const headers = {};
  return {
    headers,
    setHeader(name, value) { headers[name.toLowerCase()] = value; },
    getHeader(name) { return headers[name.toLowerCase()]; },
  };
}

describe('Xaman resume cookie', () => {
  it('sets an HttpOnly cookie and reads it back only with the page CSRF header', () => {
    const response = fakeResponse();
    setXamanResumeCookie({ headers: { 'x-forwarded-proto': 'https' } }, response, 'releaseKey', ID, SECRET, Date.now() + 600000);
    const cookies = response.getHeader('set-cookie');
    assert.equal(cookies.length, 1);
    assert.match(cookies[0], /^__Host-vc_xaman_release_key=/);
    assert.match(cookies[0], /; HttpOnly/);
    assert.match(cookies[0], /; Secure/);
    assert.match(cookies[0], /; SameSite=Lax/);
    const cookie = cookies[0].split(';')[0];
    const https = { 'x-forwarded-proto': 'https' };
    assert.equal(readXamanResumeCookie({ headers: { ...https, cookie, 'x-verichar-csrf': '1' } }, 'releaseKey', ID), SECRET);
    assert.equal(readXamanResumeCookie({ headers: { ...https, cookie } }, 'releaseKey', ID), null, 'no CSRF header');
    assert.equal(readXamanResumeCookie({ headers: { ...https, cookie, 'x-verichar-csrf': '1' } }, 'releaseKey', '1b6f3c1e-6a7d-4c55-9d0e-2f1a3b4c5d6e'), null, 'other request');
    assert.equal(readXamanResumeCookie({ headers: { ...https, cookie, 'x-verichar-csrf': '1' } }, 'charitySignIn', ID), null, 'other flow');
  });

  it('keeps Xaman request secrets out of charity and vendor browser storage', () => {
    const charity = read('web/charity.html');
    const vendor = read('web/vendor.html');
    assert.match(charity, /const \{ requestSecret: _signInSecret, \.\.\.storedX \} = x;/);
    assert.match(charity, /sessionStorage\.setItem\(XAMAN_KEY, JSON\.stringify\(storedX\)\)/);
    assert.match(charity, /const \{ requestSecret: _decisionSecret, \.\.\.storedD \} = d;/);
    assert.match(charity, /sessionStorage\.setItem\(DECISION_KEY, JSON\.stringify\(storedD\)\)/);
    assert.match(charity, /const \{ requestSecret: _keySecret, \.\.\.storedK \} = k;/);
    assert.match(charity, /sessionStorage\.setItem\(CKEY_SIGN, JSON\.stringify\(storedK\)\)/);
    assert.match(vendor, /sessionStorage\.setItem\(KEY_SIGN, JSON\.stringify\(storedK\)\)/);
    assert.doesNotMatch(charity, /sessionStorage\.setItem\((XAMAN_KEY|DECISION_KEY|CKEY_SIGN), JSON\.stringify\([xdk]\)\)/);
    assert.doesNotMatch(vendor, /sessionStorage\.setItem\(KEY_SIGN, JSON\.stringify\(k\)\)/);
  });
});
