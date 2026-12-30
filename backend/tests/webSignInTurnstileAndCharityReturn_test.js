'use strict';

// Web sign-in on /account (email or phone code) and the Charity Portal Xaman return.
// /account must show the Cloudflare Turnstile check and send its token as challengeToken,
// because POST /v1/account/contact/start refuses a web request without it (403 security_check_failed).
// The Charity Portal must finish a Xaman sign-in when the Xaman app returns to a new tab,
// where this tab's sessionStorage is empty, using the return URL and the HttpOnly resume cookie.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..', '..');
const read = (f) => fs.readFileSync(path.join(ROOT, f), 'utf8');

function cspFor(yaml, p) {
  const lines = yaml.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const m = /^\s*- path: (\S+)\s*$/.exec(lines[i]);
    if (m && m[1] === p && /Content-Security-Policy/.test(lines[i + 1] || '')) {
      const v = /value: "(.*)"/.exec(lines[i + 2]);
      return v ? v[1] : '';
    }
  }
  return '';
}
function directive(csp, name) {
  const part = csp.split(';').map((s) => s.trim()).find((s) => s.startsWith(name + ' ') || s === name);
  return part ? part.split(/\s+/).slice(1) : [];
}

describe('/account email or phone sign-in sends the Turnstile token', () => {
  const html = read('web/account.html');
  const js = read('assets/verichar-account.js');

  it('has the site key and a place for the widget above Send my code', () => {
    assert.match(html, /<meta name="turnstile-site-key" content="0x4AAAAAAGaifTetgq1SppMC">/);
    const widget = html.indexOf('id="contactChallenge"');
    const button = html.indexOf('id="contactStart"');
    assert.ok(widget > 0 && button > widget, 'widget container sits before the Send my code button');
  });

  it('renders the widget with the action the API checks and sends challengeToken', () => {
    assert.match(js, /https:\/\/challenges\.cloudflare\.com\/turnstile\/v0\/api\.js\?render=explicit/);
    assert.match(js, /action: 'account_contact_start'/);
    assert.match(js, /if \(!turnstileToken\)[\s\S]*?body\.challengeToken = turnstileToken;/);
    assert.match(read('backend/src/api.js'), /verifyApplicationChallenge\(token, process\.env\.TURNSTILE_SECRET_KEY, 'account_contact_start'\)/);
  });

  it('resets the single-use token after every send', () => {
    const start = js.indexOf("api('/v1/account/contact/start'");
    assert.ok(start > 0);
    assert.match(js.slice(start, start + 200), /resetTurnstile\(\);/);
    assert.match(js, /window\.turnstile\.reset\(turnstileId\)/);
  });

  it('the account page CSP allows the Turnstile script, its requests and its iframe', () => {
    for (const file of ['render.yaml', 'render-static.yaml']) {
      const yaml = read(file);
      for (const p of ['/account', '/account.html', '/account/*']) {
        const csp = cspFor(yaml, p);
        assert.ok(csp, file + ' ' + p);
        assert.ok(directive(csp, 'script-src').some((source) => source === 'https://challenges.cloudflare.com'), file + ' ' + p + ' script-src');
        assert.ok(directive(csp, 'connect-src').some((source) => source === 'https://challenges.cloudflare.com'), file + ' ' + p + ' connect-src');
        assert.ok(directive(csp, 'frame-src').some((source) => source === 'https://challenges.cloudflare.com'), file + ' ' + p + ' frame-src');
        assert.ok(!directive(csp, 'script-src').includes("'unsafe-inline'"), 'no unsafe-inline scripts');
      }
    }
  });
});

describe('Charity Portal Xaman sign-in returns in a new tab', () => {
  const html = read('web/charity.html');
  const resume = html.slice(html.indexOf('function resumeXaman()'), html.indexOf('function resumeXaman()') + 2500);

  it('falls back to the request id in the return URL when sessionStorage is empty', () => {
    assert.match(resume, /if \(!x && returned && \/\^\[0-9a-f\]\{8\}/);
    assert.match(resume, /const resumedX = \{ requestId: returned\.toLowerCase\(\)/);
    assert.doesNotMatch(resume, /resumedX = \{[^}]*requestSecret/);
  });

  it('finalizes with the request id only, so the API checks the HttpOnly cookie', () => {
    assert.match(html, /x\.requestSecret \? \{ requestId: x\.requestId, requestSecret: x\.requestSecret \} : \{ requestId: x\.requestId \}/);
    assert.match(resume, /finalizeXaman\(\{ auto: true, attempts: x\.signUrl \? 4 : 1 \}\)/);
  });

  it('still keeps the request secret out of browser storage', () => {
    assert.match(html, /const \{ requestSecret: _signInSecret, \.\.\.storedX \} = x;/);
    assert.doesNotMatch(html, /localStorage\.setItem\(XAMAN_KEY/);
  });
});
