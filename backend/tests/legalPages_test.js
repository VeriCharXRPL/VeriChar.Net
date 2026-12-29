'use strict';

// Offline checks for the Privacy Policy, Terms of Use, branded 404 and favicon:
// the pages exist, are marked as drafts, are linked from every public page and
// from the waitlist consent checkbox, and are produced by the publish script.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');

const ROOT = path.join(__dirname, '..', '..');
const read = (file) => fs.readFileSync(repoFile(file), 'utf8');

describe('privacy, terms, 404 and favicon', () => {
  for (const [file, heading] of [['privacy.html', 'Privacy Policy'], ['terms.html', 'Terms of Use']]) {
    it(`${file} is a dated draft with a contact address`, () => {
      const html = read(file);
      assert.match(html, new RegExp(`<h1>${heading}</h1>`));
      assert.match(html, /Draft — pending legal review/);
      assert.match(html, /Effective and last updated:? (?:<b>)?December \d{1,2}, 2026/);
      assert.match(html, /mailto:VeriChar@proton\.me/);
      assert.match(html, new RegExp(`<link rel="canonical" href="https://verichar\\.net/${file.replace('.html', '')}">`));
    });
  }

  it('terms say Testnet-only, non-custodial, not advice, Illinois law, Apache-2.0', () => {
    const html = read('terms.html');
    for (const re of [/Testnet only/, /Mainnet is not live/, /Non-custodial/, /Not financial, investment, tax, or legal advice/,
      /State of Illinois/, /Apache License 2\.0/, /No promise of tax deductibility/]) assert.match(html, re);
  });

  it('privacy names the real processors and does not claim analytics or sales', () => {
    const html = read('privacy.html');
    for (const re of [/Render/, /Cloudflare/, /AES-256-GCM/, /do not sell/, /no analytics/]) assert.match(html, re);
  });

  it('no public page leaks a personal phone number or personal Gmail', () => {
    for (const f of ['privacy.html', 'terms.html', '404.html']) {
      assert.doesNotMatch(read(f), /gmail\.com|2248566281|\b\d{3}[-. ]\d{3}[-. ]\d{4}\b/, f);
    }
  });

  it('every public page links to /privacy and /terms', () => {
    for (const f of ['index.html', 'enterprise.html', 'how-it-works.html', 'verichar-whitepaper.html', '404.html', 'privacy.html', 'terms.html']) {
      const html = read(f);
      assert.match(html, /href="\/privacy"/, `${f} -> /privacy`);
      assert.match(html, /href="\/terms"/, `${f} -> /terms`);
    }
    assert.match(read('scripts/build-whitepaper-html.py'), /href="\/privacy"/);
  });

  it('the waitlist consent checkbox links to both documents', () => {
    const html = read('index.html');
    const label = /<label class="form-check"><input name="privacyConsent"[\s\S]*?<\/label>/.exec(html);
    assert.ok(label);
    assert.match(label[0], /href="\/privacy"/);
    assert.match(label[0], /href="\/terms"/);
  });

  it('the 404 page links home and uses absolute asset paths', () => {
    const html = read('404.html');
    assert.match(html, /href="\/"/);
    assert.doesNotMatch(html, /(?:src|href)="(?!\/|https:|mailto:|#)/);
  });

  it('sitemap lists /privacy and /terms but not the 404 page', () => {
    const xml = read('sitemap.xml');
    assert.match(xml, /<loc>https:\/\/verichar\.net\/privacy<\/loc>/);
    assert.match(xml, /<loc>https:\/\/verichar\.net\/terms<\/loc>/);
    assert.doesNotMatch(xml, /404/);
  });

  it('the publish script outputs /privacy/, /terms/, /404.html and a real favicon.ico', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vc-site-'));
    const repo = path.join(tmp, 'repo');
    fs.mkdirSync(path.join(repo, 'scripts'), { recursive: true });
    fs.copyFileSync(path.join(ROOT, 'scripts', 'publish-static-site.sh'), path.join(repo, 'scripts', 'publish-static-site.sh'));
    for (const f of fs.readdirSync(ROOT)) {
      const src = repoFile(f);
      if (['.git', 'backend', 'scripts', 'node_modules', 'site-publish'].includes(f)) continue;
      fs.cpSync(src, path.join(repo, f), { recursive: true });
    }
    // The donor release kit is published from backend/src (the one file CI tests).
    fs.mkdirSync(path.join(repo, 'backend', 'src'), { recursive: true });
    fs.copyFileSync(path.join(ROOT, 'backend', 'src', 'releaseKit.js'), path.join(repo, 'backend', 'src', 'releaseKit.js'));
    fs.copyFileSync(path.join(ROOT, 'backend', 'src', 'keyVault.js'), path.join(repo, 'backend', 'src', 'keyVault.js'));
    fs.mkdirSync(path.join(repo, 'backend', 'src', 'vendor'), { recursive: true });
    fs.copyFileSync(path.join(ROOT, 'backend', 'src', 'vendor', 'verichar-pq.js'), path.join(repo, 'backend', 'src', 'vendor', 'verichar-pq.js'));
    execFileSync('sh', [path.join(repo, 'scripts', 'publish-static-site.sh')]);
    const out = path.join(repo, 'site-publish');
    for (const f of ['privacy/index.html', 'terms/index.html', 'privacy.html', 'terms.html', '404.html', 'assets/verichar-release-kit.js']) {
      assert.ok(fs.existsSync(path.join(out, f)), f);
    }
    const ico = fs.readFileSync(path.join(out, 'favicon.ico'));
    assert.deepEqual([...ico.subarray(0, 4)], [0, 0, 1, 0], 'ICO header');
    assert.ok(ico.readUInt16LE(4) >= 3, 'multi-size icon');
    fs.rmSync(tmp, { recursive: true, force: true });
  });
});
