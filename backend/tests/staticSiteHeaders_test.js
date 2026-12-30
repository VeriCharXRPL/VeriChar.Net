'use strict';

// Offline checks for the verichar.net static-site headers and deploy settings in
// render.yaml, so a CSP edit cannot silently block a script, font, or frame the
// public pages load, and the API build stays reproducible.
// H3 (December 2026): CSP is per page with SHA-256 hashes of each inline script; these
// tests recompute the hashes themselves, so a page edit without regenerating fails here.

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');
const pageSecurity = require('../scripts/update-page-security');

const ROOT = path.join(__dirname, '..', '..');
const read = (file) => fs.readFileSync(repoFile(file), 'utf8');
const renderYaml = read('render.yaml');
const PAGES = ['index.html', 'enterprise.html', 'how-it-works.html', 'charity.html', 'review.html', 'vendor.html', 'donate.html', 'account.html'];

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
const cspRules = () => staticHeaders().filter((h) => h.name === 'Content-Security-Policy');
const pageConfig = (file) => pageSecurity.PAGES.find((p) => p.file === file);

function cspDirectives(file) {
  const cfg = pageConfig(file);
  assert.ok(cfg, file + ' has a CSP entry in update-page-security.js');
  const rule = cspRules().find((h) => h.path === cfg.paths[0]);
  assert.ok(rule, file + ': render.yaml sets its Content-Security-Policy');
  const out = {};
  for (const part of rule.value.split(';').map((p) => p.trim()).filter(Boolean)) {
    const [name, ...sources] = part.split(/\s+/);
    out[name] = sources;
  }
  return out;
}

/** Independent re-computation of the inline <script> hashes (not using the generator). */
function expectedInlineHashes(html) {
  const out = [];
  for (const m of html.matchAll(/<script(\s[^>]*)?>([\s\S]*?)<\/script>/gi)) {
    const attrs = m[1] || '';
    if (/\ssrc=/.test(attrs) || /type="application\/ld\+json"/.test(attrs)) continue;
    out.push("'sha256-" + createHash('sha256').update(m[2]).digest('base64') + "'");
  }
  return out;
}

const origin = (url) => new URL(url).origin;

describe('verichar.net static-site security headers (render.yaml)', () => {
  it('sets HSTS, anti-framing, nosniff, Referrer-Policy and COOP on every path, and Permissions-Policy per page', () => {
    const byName = Object.fromEntries(staticHeaders().filter((h) => h.path === '/*').map((h) => [h.name, h]));
    for (const name of ['Strict-Transport-Security', 'X-Frame-Options', 'X-Content-Type-Options', 'Referrer-Policy', 'Cross-Origin-Opener-Policy']) {
      assert.ok(byName[name], name);
    }
    assert.ok(!byName['Permissions-Policy'], 'no catch-all Permissions-Policy: it would overlap the per-page rules');
    assert.match(byName['Strict-Transport-Security'].value, /^max-age=63072000; includeSubDomains; preload$/);
    assert.equal(byName['X-Frame-Options'].value, 'DENY');
    assert.equal(byName['X-Content-Type-Options'].value, 'nosniff');
    assert.equal(byName['Referrer-Policy'].value, 'strict-origin-when-cross-origin');
    // COOP same-origin (MDN / HTML Standard 7.1.3): one /* rule, so it never overlaps another COOP rule.
    assert.equal(byName['Cross-Origin-Opener-Policy'].value, 'same-origin');
    assert.equal(staticHeaders().filter((h) => h.name === 'Cross-Origin-Opener-Policy').length, 1, 'exactly one COOP rule');
    const pps = staticHeaders().filter((h) => h.name === 'Permissions-Policy');
    const ppPaths = pps.map((h) => h.path);
    assert.equal(new Set(ppPaths).size, ppPaths.length, 'one Permissions-Policy per path');
    for (const page of pageSecurity.PAGES) {
      const sensors = ['charity.html', 'vendor.html', 'verinow/verinow.html', 'veripro/veripro.html'].includes(page.file);
      for (const p of page.paths) {
        const rule = pps.find((h) => h.path === p);
        assert.ok(rule, p);
        const pp = rule.value;
        for (const feature of ['microphone', 'payment']) assert.match(pp, new RegExp(feature + '=\\(\\)'), p);
        // Only the signed-in vendor and charity pages may ask for the camera and live location.
        for (const feature of ['camera', 'geolocation']) assert.match(pp, new RegExp(feature + (sensors ? '=\\(self\\)' : '=\\(\\)')), p + ' ' + feature);
        // The YouTube embed delegates these; disabling them at the top level would break it.
        for (const feature of ['autoplay', 'encrypted-media', 'fullscreen', 'picture-in-picture']) {
          assert.doesNotMatch(pp, new RegExp(feature + '='), feature);
        }
      }
    }
  });

  it('H3: CSP is per page, never overlapping, and covers every HTML page', () => {
    const rules = cspRules();
    assert.ok(!rules.some((r) => r.path === '/*' || r.path === '/**/*'), 'no catch-all CSP rule (overlap behavior is undocumented)');
    const paths = rules.map((r) => r.path);
    assert.equal(new Set(paths).size, paths.length, 'each path has exactly one CSP rule');
    const htmlFiles = fs.readdirSync(path.join(ROOT, 'web')).filter((f) => f.endsWith('.html'));
    for (const f of htmlFiles) {
      const cfg = pageConfig(f);
      assert.ok(cfg, f + ' is listed in update-page-security.js');
      for (const p of cfg.paths) assert.ok(paths.includes(p), f + ' -> ' + p);
    }
    assert.deepEqual(pageSecurity.run({ check: true }), [], 'run: node backend/scripts/update-page-security.js');
  });

  it('H3: script-src is hash-based: no unsafe-inline, every inline script hashed, nothing else allowed', () => {
    for (const cfg of pageSecurity.PAGES) {
      const html = read(cfg.file);
      const d = cspDirectives(cfg.file);
      assert.ok(!d['script-src'].includes("'unsafe-inline'"), cfg.file + ': no unsafe-inline scripts');
      assert.deepEqual(d['script-src-attr'], ["'none'"], cfg.file + ': no inline event handlers');
      const hashes = expectedInlineHashes(html);
      for (const h of hashes) assert.ok(d['script-src'].includes(h), cfg.file + ': inline script hash ' + h);
      const extra = d['script-src'].filter((s) => s !== "'self'" && !hashes.includes(s));
      for (const s of extra) assert.ok(['https://challenges.cloudflare.com'].includes(s), cfg.file + ': unexpected script source ' + s);
      assert.doesNotMatch(html, /\son[a-z]+="/, cfg.file + ': no inline event handler attributes');
      // Every rule for this page carries the same value.
      const values = new Set(cspRules().filter((r) => cfg.paths.includes(r.path)).map((r) => r.value));
      assert.equal(values.size, 1, cfg.file);
    }
  });

  it('H3: no page loads the Tailwind CDN (how-it-works.html uses inline, pre-built Tailwind CSS)', () => {
    for (const f of ['donate.html', 'charity.html', 'vendor.html', 'account.html', 'index.html', 'how-it-works.html']) {
      assert.doesNotMatch(read(f), /cdn\.tailwindcss\.com/, f);
      assert.ok(!cspDirectives(f)['script-src'].includes('https://cdn.tailwindcss.com'), f);
    }
    for (const r of cspRules()) assert.ok(!r.value.includes('cdn.tailwindcss.com'), r.path + ': no Tailwind CDN in any CSP');
    assert.doesNotMatch(read('how-it-works.html'), /<script[^>]+src="https?:/, 'how-it-works.html loads no external script');
    assert.ok(!cspDirectives('account.html')['script-src'].some((s) => s.startsWith("'sha256-")), 'account.html has no inline script at all');
  });

  it('404 fallback: 404.html carries the same CSP as its /404.html header in a meta tag', () => {
    // Render matches header rules on the requested path, so unknown URLs that fall back to
    // 404.html get no CSP header. The meta tag applies the /404.html policy to those responses.
    const rule = cspRules().find((r) => r.path === '/404.html');
    assert.ok(rule, '/404.html CSP rule');
    const metas = [...read('404.html').matchAll(/<meta http-equiv="Content-Security-Policy" content="([^"]*)">/g)];
    assert.equal(metas.length, 1, '404.html has exactly one CSP meta tag');
    assert.equal(metas[0][1], rule.value, 'meta CSP equals the /404.html header CSP');
    // No catch-all CSP or Permissions-Policy: Render does not document how overlapping rules combine.
    assert.ok(!staticHeaders().some((h) => (h.path === '/*' || h.path === '/**/*') && ['Content-Security-Policy', 'Permissions-Policy'].includes(h.name)));
  });

  it('404 clean URLs: /404 and /404/* carry the same CSP and Permissions-Policy headers as /404.html', () => {
    // Live verichar.net: /404 and /404/ serve 404.html with status 200 but matched no header rule,
    // so they had no CSP or Permissions-Policy header. Render matches rules on the requested path.
    const headers = staticHeaders();
    const pick = (p, name) => headers.filter((h) => h.path === p && h.name === name);
    for (const name of ['Content-Security-Policy', 'Permissions-Policy']) {
      const base = pick('/404.html', name);
      assert.equal(base.length, 1, '/404.html ' + name);
      for (const p of ['/404', '/404/*']) {
        const got = pick(p, name);
        assert.equal(got.length, 1, p + ' has exactly one ' + name + ' rule');
        assert.equal(got[0].value, base[0].value, p + ' ' + name + ' equals /404.html');
      }
    }
    const csp = pick('/404', 'Content-Security-Policy')[0].value;
    assert.doesNotMatch(csp, /script-src[^;]*'unsafe-inline'/, '404 script-src stays hash/self only');
    assert.match(csp, /frame-ancestors 'none'/);
    // The new rules only touch the /404 namespace, so they cannot overlap another page's rules.
    for (const h of headers.filter((x) => ['Content-Security-Policy', 'Permissions-Policy'].includes(x.name))) {
      if (/^\/404(\.html|\/\*)?$/.test(h.path)) continue;
      assert.ok(!h.path.startsWith('/404'), h.path + ' unexpected 404-namespace rule');
    }
  });

  it('alias URLs: /index, /index/, /verichar-whitepaper and /verichar-whitepaper/ carry the same CSP and Permissions-Policy as their page', () => {
    // Live verichar.net (checked Dec 17, 2026): these extensionless aliases serve index.html or
    // verichar-whitepaper.html with status 200 but matched no header rule, so they had no CSP or
    // Permissions-Policy header. Render matches header rules on the requested path.
    const headers = staticHeaders();
    const pick = (p, name) => headers.filter((h) => h.path === p && h.name === name);
    const aliases = [
      ['/index.html', ['/index', '/index/']],
      ['/verichar-whitepaper.html', ['/verichar-whitepaper', '/verichar-whitepaper/']],
    ];
    for (const [page, paths] of aliases) {
      for (const name of ['Content-Security-Policy', 'Permissions-Policy']) {
        const base = pick(page, name);
        assert.equal(base.length, 1, page + ' ' + name);
        for (const p of paths) {
          const got = pick(p, name);
          assert.equal(got.length, 1, p + ' has exactly one ' + name + ' rule');
          assert.equal(got[0].value, base[0].value, p + ' ' + name + ' equals ' + page);
        }
      }
    }
    const index = pick('/index', 'Content-Security-Policy')[0].value;
    assert.doesNotMatch(index, /script-src[^;]*'unsafe-inline'/, 'index alias script-src stays hash-based');
    assert.match(index, /frame-ancestors 'none'/);
    // Exact alias rules only: no /index/* or /verichar-whitepaper/* glob that could overlap them.
    for (const h of headers.filter((x) => ['Content-Security-Policy', 'Permissions-Policy'].includes(x.name))) {
      assert.ok(!h.path.startsWith('/index/') || h.path === '/index/', h.path + ' unexpected /index/ rule');
      assert.ok(!h.path.startsWith('/verichar-whitepaper/') || h.path === '/verichar-whitepaper/', h.path + ' unexpected /verichar-whitepaper/ rule');
    }
    // render-static.yaml carries the same alias rules (it mirrors the render.yaml verichar-web block).
    const staticYaml = read('render-static.yaml');
    for (const p of ['/index', '/index/', '/verichar-whitepaper', '/verichar-whitepaper/']) {
      for (const name of ['Content-Security-Policy', 'Permissions-Policy']) {
        const re = new RegExp('- path: ' + p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\n\\s+name: ' + name + '\n', 'g');
        assert.equal((staticYaml.match(re) || []).length, 1, 'render-static.yaml ' + p + ' ' + name);
      }
    }
  });

  it('CSP locks framing, plugins and base/form targets on every page', () => {
    for (const cfg of pageSecurity.PAGES) {
      const d = cspDirectives(cfg.file);
      assert.deepEqual(d['default-src'], ["'self'"]);
      assert.deepEqual(d['frame-ancestors'], ["'none'"]);
      assert.deepEqual(d['object-src'], ["'none'"]);
      assert.deepEqual(d['base-uri'], ["'self'"]);
      assert.deepEqual(d['form-action'], ["'self'"]);
      assert.ok(!Object.values(d).flat().includes("'unsafe-eval'"));
      assert.ok(!Object.values(d).flat().includes('*'));
    }
  });

  it('first-party scripts are pinned with Subresource Integrity that matches the published file', () => {
    for (const cfg of pageSecurity.PAGES) {
      const html = read(cfg.file);
      for (const m of html.matchAll(/<script src="(\/assets\/[^"]+)"([^>]*)>/g)) {
        const integrity = /integrity="(sha384-[A-Za-z0-9+/=]+)"/.exec(m[2]);
        assert.ok(integrity, cfg.file + ': ' + m[1] + ' has SRI');
        const source = pageSecurity.SRI_SOURCES[m[1]];
        assert.ok(source, m[1] + ' has a known source');
        assert.equal(integrity[1], 'sha384-' + createHash('sha384').update(fs.readFileSync(path.join(ROOT, source))).digest('base64'), cfg.file + ': ' + m[1]);
      }
    }
  });

  it('CSP allows every external script, stylesheet, font host, iframe and API the pages use', () => {
    for (const page of PAGES) {
      const html = read(page);
      const d = cspDirectives(page);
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
      if (/xumm|qrUrl/.test(html + (page === 'account.html' ? read('assets/verichar-account.js') : ''))) {
        assert.ok(d['img-src'].includes('https://xumm.app'), page + ': Xaman QR image');
        assert.ok(d['connect-src'].includes('wss://xumm.app') || page === 'account.html', page + ': Xaman status websocket');
      }
      assert.ok(!d['script-src'].some((src) => /xumm|xaman/.test(src)), 'no third-party wallet script runs on verichar.net');
    }
    // Turnstile needs its script host and its challenge iframe (home page and Charity Portal).
    for (const page of ['index.html', 'charity.html']) {
      assert.ok(cspDirectives(page)['script-src'].includes('https://challenges.cloudflare.com'), page);
      assert.ok(cspDirectives(page)['frame-src'].includes('https://challenges.cloudflare.com'), page);
    }
    assert.deepEqual(cspDirectives('donate.html')['frame-src'], ["'none'"]);
  });

  it('M2: the API is pinned to Testnet and account security is enforced in render.yaml', () => {
    assert.match(renderYaml, /- key: NETWORK\n\s+value: testnet\n/);
    assert.doesNotMatch(renderYaml, /- key: MAINNET_ENABLED/);
    assert.match(renderYaml, /- key: ACCOUNT_SECURITY_ENFORCED\n\s+value: "true"\n/);
    assert.match(renderYaml, /- key: SMS_PROVIDER\n\s+sync: false/);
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


describe('render-static.yaml: static-only Blueprint mirrors the render.yaml verichar-web block', () => {
  const staticYaml = read('render-static.yaml');
  // Service entries that are actually active (commented-out lines ignored).
  const activeLines = staticYaml.split('\n').filter((l) => l.trim() && !l.trim().startsWith('#'));
  /** The verichar-web block: from its "- type: web" line up to the next top-level service (or end). */
  const webBlockOf = (yaml) => {
    const start = yaml.indexOf('  - type: web\n    name: verichar-web\n');
    assert.ok(start >= 0, 'verichar-web block present');
    const next = yaml.indexOf('\n  - type: ', start + 1);
    return next < 0 ? yaml.slice(start) : yaml.slice(start, next + 1);
  };

  it('defines ONLY the verichar-web static site (no API, database, or cron resources)', () => {
    assert.deepEqual(activeLines.filter((l) => /^[a-zA-Z]/.test(l)), ['services:'], 'only the top-level services list');
    assert.deepEqual(activeLines.filter((l) => /^  - /.test(l)), ['  - type: web'], 'exactly one service');
    assert.deepEqual(activeLines.filter((l) => /^    name: /.test(l)), ['    name: verichar-web']);
    assert.ok(activeLines.includes('    runtime: static'));
    assert.doesNotMatch(activeLines.join('\n'), /verichar-api|verichar-db|verichar-registry-sync|runtime: node|rootDir:|envVars:|^databases:|type: (cron|pserv|worker|keyvalue|redis)/m);
  });

  it('its verichar-web block is byte-for-byte identical to render.yaml (headers, routes, build, publish path)', () => {
    const expected = webBlockOf(renderYaml);
    assert.equal(webBlockOf(staticYaml), expected);
    assert.equal(staticYaml, pageSecurity.STATIC_HEADER + expected, 'header comment + verichar-web block, nothing else');
    for (const key of ['buildCommand: sh scripts/publish-static-site.sh', 'staticPublishPath: ./site-publish', '    headers:', '    routes:']) {
      assert.ok(expected.includes(key), key);
    }
    const count = (b, re) => (b.match(re) || []).length;
    assert.equal(count(webBlockOf(staticYaml), /^      - path: /gm), count(expected, /^      - path: /gm));
    assert.ok(count(expected, /name: Content-Security-Policy/g) > 0);
    assert.ok(count(expected, /name: Permissions-Policy/g) > 0);
    for (const yaml of [webBlockOf(staticYaml), expected]) {
      assert.equal(count(yaml, /- path: \/\*\n\s+name: Cross-Origin-Opener-Policy\n\s+value: same-origin\n/g), 1, 'one /* Cross-Origin-Opener-Policy: same-origin rule');
    }
  });

  it('update-page-security.js keeps render-static.yaml in sync (no drift)', () => {
    assert.deepEqual(pageSecurity.run({ check: true }), [], 'run: node backend/scripts/update-page-security.js');
  });
});

describe('static-site Cross-Origin-Resource-Policy in both Blueprints', () => {
  // The backend has no YAML dependency. Parse the block mappings and sequences used by
  // these Blueprints, and fail on any syntax this reader does not understand.
  function parseBlueprint(text, file) {
    const rows = [];
    text.split(/\r?\n/).forEach((raw, i) => {
      if (!raw.trim() || /^\s*#/.test(raw)) return;
      const indent = raw.length - raw.trimStart().length;
      rows.push({ indent, content: raw.trim(), line: i + 1 });
    });
    let pos = 0;
    const fail = (row, message) => { throw new Error(file + ':' + row.line + ': ' + message); };
    const isItem = (row) => row.content === '-' || row.content.startsWith('- ');

    function scalar(value, row) {
      let end = -1;
      let result;
      if (value[0] === '"') {
        for (let i = 1; i < value.length; i++) {
          if (value[i] === '\\') { i++; continue; }
          if (value[i] === '"') { end = i + 1; break; }
        }
        if (end < 0) return fail(row, 'unterminated double-quoted value');
        try { result = JSON.parse(value.slice(0, end)); }
        catch { return fail(row, 'unsupported double-quoted value'); }
      } else if (value[0] === "'") {
        result = '';
        for (let i = 1; i < value.length; i++) {
          if (value[i] === "'") {
            if (value[i + 1] === "'") { result += "'"; i++; continue; }
            end = i + 1;
            break;
          }
          result += value[i];
        }
        if (end < 0) return fail(row, 'unterminated single-quoted value');
      } else {
        if (/^[\[{|>&*!%@\x60]/.test(value)) return fail(row, 'unsupported YAML syntax');
        return value.replace(/\s+#.*$/, '').trim();
      }
      const rest = value.slice(end).trim();
      if (rest && !rest.startsWith('#')) return fail(row, 'unexpected text after quoted value');
      return result;
    }

    function node(indent) {
      const row = rows[pos];
      if (isItem(row)) {
        const list = [];
        while (pos < rows.length && rows[pos].indent === indent && isItem(rows[pos])) {
          const item = rows[pos];
          const rest = item.content.slice(1).trimStart();
          if (!rest) return fail(item, 'unsupported empty list item');
          if (/^[A-Za-z0-9_.-]+:(?:\s|$)/.test(rest) || rest.startsWith('- ')) {
            item.indent += item.content.length - rest.length;
            item.content = rest;
            list.push(node(item.indent));
          } else {
            pos++;
            list.push(scalar(rest, item));
          }
        }
        return list;
      }
      const map = Object.create(null);
      while (pos < rows.length && rows[pos].indent === indent && !isItem(rows[pos])) {
        const item = rows[pos++];
        const match = /^([A-Za-z0-9_.-]+):(?:\s+(.*))?$/.exec(item.content);
        if (!match) return fail(item, 'unsupported YAML syntax');
        const key = match[1];
        const value = (match[2] || '').trim();
        if (Object.hasOwn(map, key)) return fail(item, 'duplicate key ' + key);
        if (!value || value.startsWith('#')) {
          const next = rows[pos];
          if (next && next.indent > indent) map[key] = node(next.indent);
          else if (next && next.indent === indent && isItem(next)) map[key] = node(indent);
          else map[key] = null;
        } else {
          map[key] = scalar(value, item);
        }
      }
      return map;
    }

    assert.ok(rows.length, file + ' is empty');
    const doc = node(rows[0].indent);
    if (pos !== rows.length) fail(rows[pos], 'unexpected indentation');
    return doc;
  }

  for (const file of ['render.yaml', 'render-static.yaml']) {
    it(file + ' sends Cross-Origin-Resource-Policy: same-site on every static-site path', () => {
      const doc = parseBlueprint(read(file), file);
      assert.ok(Array.isArray(doc.services), file + ' services');
      const staticSites = doc.services.filter((s) => s.runtime === 'static' || s.env === 'static');
      assert.ok(staticSites.length > 0, file + ' defines a static site');
      for (const site of staticSites) {
        const headers = site.headers || [];
        const corp = headers.filter((h) => String(h.name).toLowerCase() === 'cross-origin-resource-policy');
        // Like COOP, one /* rule covers pages and every asset. Render does not document
        // what happens when several rules for the same header overlap.
        assert.deepEqual(corp.map((h) => ({ path: h.path, value: h.value })), [{ path: '/*', value: 'same-site' }], file + ' ' + site.name);
        const matches = (pattern, target) => pattern.endsWith('/*')
          ? target.startsWith(pattern.slice(0, -1))
          : pattern === target;
        const paths = new Set(headers.map((h) => h.path));
        for (const p of paths) {
          const targets = p.endsWith('/*') ? [p.slice(0, -1), p.slice(0, -1) + 'file'] : [p];
          for (const target of targets) {
            const applicable = corp.filter((h) => matches(h.path, target));
            assert.equal(applicable.length, 1, file + ' ' + p + ' must receive one CORP header');
            assert.equal(applicable[0].value, 'same-site', file + ' ' + p);
          }
        }
      }
    });

    it(file + ' does not set Cross-Origin-Embedder-Policy', () => {
      const doc = parseBlueprint(read(file), file);
      const found = [];
      const visit = (value) => {
        if (typeof value === 'string') {
          if (/cross-origin-embedder-policy/i.test(value)) found.push(value);
        } else if (Array.isArray(value)) {
          value.forEach(visit);
        } else if (value && typeof value === 'object') {
          for (const [key, child] of Object.entries(value)) {
            visit(key);
            visit(child);
          }
        }
      };
      visit(doc);
      assert.deepEqual(found, [], file + ' must not restrict cross-site Turnstile or Xaman resources');
    });
  }
});
