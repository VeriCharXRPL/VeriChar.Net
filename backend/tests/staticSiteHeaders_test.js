'use strict';

// Offline checks for the verichar.net static-site headers and deploy settings in
// render.yaml, so a CSP edit cannot silently block a script, font, or frame the
// public pages load, and the API build stays reproducible.

const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const ROOT = path.join(__dirname, '..', '..');
const read = (file) => fs.readFileSync(path.join(ROOT, file), 'utf8');
const renderYaml = read('render.yaml');
const PAGES = ['index.html', 'enterprise.html', 'demo.html', 'charity.html', 'review.html', 'vendor.html', 'donate.html'];

/** Header rules of the static service: [{ path, name, value }]. */
function staticHeaders() {
  const block = renderYaml.split(/\n  - type: web\n/)[1];
  const rules = [];
  const re = /- path: (\S+)\n\s+name: ([^\n]+)\n\s+value: ([^\n]+)/g;
  let m;
  while ((m = re.exec(block.split('\n  - type: web')[0])) !== null) {
    rules.push({ path: m[1], name: m[2].trim(), value: m[3].trim().replace(/^"|"$/g, '') });
  }
  return rules;
}

function cspDirectives() {
  const csp = staticHeaders().find((h) => h.name === 'Content-Security-Policy');
  assert.ok(csp, 'static site sets Content-Security-Policy');
  const out = {};
  for (const part of csp.value.split(';').map((p) => p.trim()).filter(Boolean)) {
    const [name, ...sources] = part.split(/\s+/);
    out[name] = sources;
  }
  return out;
}

const origin = (url) => new URL(url).origin;

describe('verichar.net static-site security headers (render.yaml)', () => {
  it('sets CSP, HSTS, anti-framing, nosniff, Referrer-Policy and Permissions-Policy on every path', () => {
    const byName = Object.fromEntries(staticHeaders().map((h) => [h.name, h]));
    for (const name of ['Content-Security-Policy', 'Strict-Transport-Security', 'X-Frame-Options',
      'X-Content-Type-Options', 'Referrer-Policy', 'Permissions-Policy']) {
      assert.ok(byName[name], name);
      assert.equal(byName[name].path, '/*', name);
    }
    assert.match(byName['Strict-Transport-Security'].value, /^max-age=31536000; includeSubDomains$/);
    assert.equal(byName['X-Frame-Options'].value, 'DENY');
    assert.equal(byName['X-Content-Type-Options'].value, 'nosniff');
    assert.equal(byName['Referrer-Policy'].value, 'strict-origin-when-cross-origin');
    const pp = byName['Permissions-Policy'].value;
    for (const feature of ['camera', 'microphone', 'geolocation', 'payment']) assert.match(pp, new RegExp(`${feature}=\\(\\)`));
    // The YouTube embed delegates these; disabling them at the top level would break it.
    for (const feature of ['autoplay', 'encrypted-media', 'fullscreen', 'picture-in-picture']) {
      assert.doesNotMatch(pp, new RegExp(`${feature}=`), feature);
    }
  });

  it('CSP locks framing, plugins and base/form targets', () => {
    const d = cspDirectives();
    assert.deepEqual(d['default-src'], ["'self'"]);
    assert.deepEqual(d['frame-ancestors'], ["'none'"]);
    assert.deepEqual(d['object-src'], ["'none'"]);
    assert.deepEqual(d['base-uri'], ["'self'"]);
    assert.deepEqual(d['form-action'], ["'self'"]);
    assert.ok(!Object.values(d).flat().includes("'unsafe-eval'"));
    assert.ok(!Object.values(d).flat().includes('*'));
  });

  it('CSP allows every external script, stylesheet, font host, iframe and API the pages use', () => {
    const d = cspDirectives();
    for (const page of PAGES) {
      const html = read(page);
      for (const [, src] of html.matchAll(/<script[^>]+src="(https:[^"]+)"/g)) {
        assert.ok(d['script-src'].includes(origin(src)), `${page}: script ${src}`);
      }
      for (const [, src] of html.matchAll(/\.src\s*=\s*'(https:[^']+)'/g)) {
        assert.ok(d['script-src'].includes(origin(src)), `${page}: dynamic script ${src}`);
      }
      for (const [, href] of html.matchAll(/<link[^>]+href="(https:[^"]+)"[^>]*rel="stylesheet"/g)) {
        assert.ok(d['style-src'].includes(origin(href)), `${page}: stylesheet ${href}`);
      }
      if (html.includes('fonts.googleapis.com/css')) assert.ok(d['font-src'].includes('https://fonts.gstatic.com'), page);
      for (const [, src] of html.matchAll(/<iframe[^>]+src="(https:[^"]+)"/g)) {
        assert.ok(d['frame-src'].includes(origin(src)), `${page}: iframe ${src}`);
      }
      for (const [, api] of html.matchAll(/name="verichar-api-base-url" content="(https:[^"]+)"/g)) {
        assert.ok(d['connect-src'].includes(origin(api)), `${page}: API ${api}`);
      }
      if (/<script(?![^>]*\bsrc=)(?![^>]*application\/ld\+json)[^>]*>/.test(html)) {
        assert.ok(d['script-src'].includes("'unsafe-inline'"), `${page}: inline script`);
      }
    }
    // Turnstile needs its script host and its challenge iframe.
    assert.ok(d['script-src'].includes('https://challenges.cloudflare.com'));
    assert.ok(d['frame-src'].includes('https://challenges.cloudflare.com'));
    // Xaman sign-in (charity.html): QR image and status websocket only; no Xaman script.
    assert.ok(d['img-src'].includes('https://xumm.app'));
    assert.ok(d['connect-src'].includes('wss://xumm.app'));
    assert.ok(!d['script-src'].some((src) => /xumm|xaman/.test(src)), 'no third-party wallet script runs on verichar.net');
  });

  it('keeps the reviewer workspace out of search engines and the sitemap', () => {
    const html = read('review.html');
    assert.match(html, /<meta name="robots" content="noindex,nofollow,noarchive">/);
    assert.doesNotMatch(read('sitemap.xml'), /review/);
    for (const path of ['/review', '/review.html', '/review/*']) {
      assert.ok(staticHeaders().some((h) => h.path === path && h.name === 'X-Robots-Tag' && /noindex/.test(h.value)), path);
    }
    assert.match(read('scripts/publish-static-site.sh'), /review\/index\.html/);
    // Untrusted application data is never parsed as HTML on the reviewer page.
    assert.doesNotMatch(html, /innerHTML|outerHTML|insertAdjacentHTML|document\.write/);
  });

  it('API build is reproducible: npm ci from the lockfile on a pinned Node major', () => {
    assert.match(renderYaml, /buildCommand: npm ci --omit=dev\n/);
    assert.doesNotMatch(renderYaml, /buildCommand: npm install/);
    const pkg = JSON.parse(read('backend/package.json'));
    const lock = JSON.parse(read('backend/package-lock.json'));
    assert.equal(pkg.engines.node, '>=22 <23');
    assert.deepEqual(lock.packages[''].engines, pkg.engines);
    assert.match(renderYaml, /- key: NODE_VERSION\n\s+value: "22"/);
    assert.match(read('.github/workflows/backend-tests.yml'), /node-version: 22/);
  });

  it('publishes an RFC 9116 security.txt pointing at the disclosure policy', () => {
    const txt = read('.well-known/security.txt');
    assert.match(txt, /^Contact: mailto:VeriChar@proton\.me$/m);
    assert.match(txt, /^Policy: https:\/\/github\.com\/VeriCharXRPL\/VeriChar\.Net\/blob\/main\/SECURITY\.md$/m);
    const expires = /^Expires: (\S+)$/m.exec(txt);
    assert.ok(expires, 'Expires is required by RFC 9116');
    assert.equal(new Date(expires[1]).toISOString(), expires[1]);
    assert.match(read('scripts/publish-static-site.sh'), /\.well-known/);
  });
});
