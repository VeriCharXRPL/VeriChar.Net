'use strict';

// Offline checks for the "Hard Questions, Straight Answers" page (/hurdles) and its Markdown twin:
// every question carries one of the four status labels, the FAQPage JSON-LD matches the visible
// text, the page is linked and published, and nothing private or off-message leaks into it.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const ROOT = path.join(__dirname, '..', '..');
const read = (file) => fs.readFileSync(path.join(ROOT, file), 'utf8');

const LABELS = [
  'Addressed by design',
  'Path defined, waiting on an external party',
  'Open, under legal review',
  'Open design question',
];

// Wording the public docs never use (the founder is presented as the solo founder and builder).
const OFF_MESSAGE = new RegExp(['\\bA', 'I\\b|artificial intelligence|\\bLLM\\b|chatbot|code generator'].join(''), 'i');

const decode = (s) => s
  .replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/&#39;/g, "'")
  .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
// Same rule as scripts/build-hurdles-page.py: block tags become spaces, inline tags vanish.
const toText = (fragment) => decode(fragment
  .replace(/<\/?(?:p|li|ul|ol|div|br|h[1-6]|tr|td|th|table|article)\b[^>]*>/g, ' ')
  .replace(/<[^>]+>/g, ''))
  .replace(/\s+/g, ' ').trim();

const html = read('hurdles.html');
const md = read('HURDLES_AND_ANSWERS.md');
const ldMatch = /<script type="application\/ld\+json">([\s\S]*?)<\/script>/.exec(html);

describe('hurdles page (/hurdles) and HURDLES_AND_ANSWERS.md', () => {
  it('has a good title, description, canonical, Open Graph and Twitter tags', () => {
    assert.match(html, /<title>[^<]{20,70}<\/title>/);
    const desc = /<meta name="description" content="([^"]+)"/.exec(html);
    assert.ok(desc && desc[1].length >= 80 && desc[1].length <= 160, 'meta description length');
    assert.match(html, /<link rel="canonical" href="https:\/\/verichar\.net\/hurdles">/);
    for (const re of [/property="og:title"/, /property="og:description"/, /property="og:url" content="https:\/\/verichar\.net\/hurdles"/,
      /property="og:image" content="https:\/\/verichar\.net\/og-card-v2\.png"/, /name="twitter:card"/]) assert.match(html, re);
    assert.match(html, /<meta name="robots" content="index,follow/);
  });

  it('every question is an article with exactly one of the four status labels', () => {
    const articles = html.match(/<article class="h" id="[^"]+">[\s\S]*?<\/article>/g) || [];
    assert.ok(articles.length >= 15, `expected a full set of hurdles, got ${articles.length}`);
    for (const a of articles) {
      const found = LABELS.filter((l) => a.includes(`>${l}</span>`));
      assert.equal(found.length, 1, a.slice(0, 80));
      assert.match(a, /What is still open\./);
      assert.match(a, /The concern\./);
    }
  });

  it('covers the four core critiques and the vendor-incentive and IRS-records points', () => {
    for (const id of ['last-mile-verification', 'crypto-friction', 'audit-ready-records', 'tax-deductibility',
      'restricted-giving-vs-overhead', 'vendor-incentive', 'money-transmitter', 'who-are-the-oracles', 'price-volatility', 'is-it-live']) {
      assert.match(html, new RegExp(`<article class="h" id="${id}">`), id);
    }
    const records = /<article class="h" id="audit-ready-records">[\s\S]*?<\/article>/.exec(html)[0];
    assert.match(records, /does not submit anything to the IRS/);
    assert.match(records, /does not issue tax receipts/);
    const incentive = /<article class="h" id="vendor-incentive">[\s\S]*?<\/article>/.exec(html)[0];
    assert.match(incentive, /how the vendor gets paid/);
    assert.match(incentive, /locked before the vendor ships/);
  });

  it('legal questions are never labeled as settled', () => {
    for (const id of ['tax-deductibility', 'money-transmitter', 'charitable-solicitation']) {
      const a = new RegExp(`<article class="h" id="${id}">[\\s\\S]*?</article>`).exec(html)[0];
      assert.ok(a.includes('>Open, under legal review</span>'), id);
    }
  });

  it('FAQPage JSON-LD parses and each answer matches the visible text', () => {
    assert.ok(ldMatch, 'JSON-LD present');
    const ld = JSON.parse(ldMatch[1].replace(/<\\\//g, '</'));
    const faq = ld['@graph'].find((n) => n['@type'] === 'FAQPage');
    assert.ok(faq);
    const articles = html.match(/<article class="h" id="[^"]+">[\s\S]*?<\/article>/g);
    assert.equal(faq.mainEntity.length, articles.length);
    const visible = toText(html.replace(/<script[\s\S]*?<\/script>/g, '').replace(/<style[\s\S]*?<\/style>/g, ''));
    for (const q of faq.mainEntity) {
      assert.equal(q['@type'], 'Question');
      assert.ok(visible.includes(toText(q.name)), `question visible: ${q.name}`);
      assert.ok(visible.includes(q.acceptedAnswer.text), `answer visible: ${q.name}`);
      assert.match(q.acceptedAnswer.text, /^Status: /);
      assert.match(q.acceptedAnswer.text, /What is still open\./);
    }
    const page = ld['@graph'].find((n) => n['@type'] === 'WebPage');
    assert.equal(page.url, 'https://verichar.net/hurdles');
    assert.equal(page.author.name, 'Brianne Salato');
  });

  it('the Markdown twin has the same questions in the same order', () => {
    const fromHtml = [...html.matchAll(/<article class="h" id="[^"]+">\s*<h3>([\s\S]*?)<\/h3>/g)].map((m) => toText(m[1]));
    const fromMd = [...md.matchAll(/^### (.+)$/gm)].map((m) => m[1].trim());
    assert.deepEqual(fromMd, fromHtml);
    for (const label of LABELS) assert.ok(md.includes(label));
  });

  it('keeps the honesty rules: Testnet prototype, no advice, no invented partners or metrics', () => {
    for (const text of [html, md]) {
      assert.match(text, /Testnet prototype/);
      assert.match(text, /not legal, tax, financial, or investment advice/);
      assert.match(text, /No oracle partner is engaged or claimed/);
      assert.match(text, /No vendor has agreed to anything/);
      assert.match(text, /no legal opinion has been obtained/i);
    }
  });

  it('does not leak a personal phone or Gmail, and stays on message', () => {
    for (const [name, text] of [['hurdles.html', html], ['HURDLES_AND_ANSWERS.md', md]]) {
      assert.doesNotMatch(text, /gmail\.com|2248566281|\b\d{3}[-. ]\d{3}[-. ]\d{4}\b/, name);
      assert.doesNotMatch(text, OFF_MESSAGE, name);
    }
    assert.match(html, /mailto:VeriChar@proton\.me/);
  });

  it('is linked from the home page, README and white paper, and listed in the sitemap', () => {
    assert.match(read('index.html'), /href="\/hurdles"/);
    assert.match(read('README.md'), /HURDLES_AND_ANSWERS\.md/);
    assert.match(read('verichar-whitepaper.html'), /href="https:\/\/verichar\.net\/hurdles"/);
    assert.match(read('verichar-whitepaper-v0.9.3.md'), /https:\/\/verichar\.net\/hurdles/);
    assert.match(read('sitemap.xml'), /<loc>https:\/\/verichar\.net\/hurdles<\/loc>/);
    assert.match(html, /href="\/privacy"/);
    assert.match(html, /href="\/terms"/);
  });

  it('white paper v0.9.3 is current and v0.9.1 / v0.9.2 stay published', () => {
    const wp = read('verichar-whitepaper.html');
    assert.match(wp, /v0\.9\.3/);
    for (const f of ['verichar-whitepaper-v0.9.1.md', 'verichar-whitepaper-v0.9.2.md', 'verichar-whitepaper-v0.9.3.md',
      'verichar-whitepaper-v0.9.1.pdf.b64', 'verichar-whitepaper-v0.9.2.pdf.b64', 'verichar-whitepaper-v0.9.3.pdf.b64']) {
      assert.ok(fs.existsSync(path.join(ROOT, f)), f);
    }
    const xml = read('sitemap.xml');
    for (const v of ['0.9.1', '0.9.2', '0.9.3']) assert.match(xml, new RegExp(`verichar-whitepaper-v${v.replace(/\./g, '\\.')}\\.pdf`));
  });

  it('the publish script outputs /hurdles/, the Markdown twin, and all three white paper PDFs', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vc-hurdles-'));
    const repo = path.join(tmp, 'repo');
    fs.mkdirSync(path.join(repo, 'scripts'), { recursive: true });
    fs.copyFileSync(path.join(ROOT, 'scripts', 'publish-static-site.sh'), path.join(repo, 'scripts', 'publish-static-site.sh'));
    for (const f of fs.readdirSync(ROOT)) {
      if (['.git', 'backend', 'scripts', 'node_modules', 'site-publish'].includes(f)) continue;
      fs.cpSync(path.join(ROOT, f), path.join(repo, f), { recursive: true });
    }
    // The donor release kit is published from backend/src (the one file CI tests).
    fs.mkdirSync(path.join(repo, 'backend', 'src'), { recursive: true });
    fs.copyFileSync(path.join(ROOT, 'backend', 'src', 'releaseKit.js'), path.join(repo, 'backend', 'src', 'releaseKit.js'));
    fs.copyFileSync(path.join(ROOT, 'backend', 'src', 'keyVault.js'), path.join(repo, 'backend', 'src', 'keyVault.js'));
    fs.mkdirSync(path.join(repo, 'backend', 'src', 'vendor'), { recursive: true });
    fs.copyFileSync(path.join(ROOT, 'backend', 'src', 'vendor', 'verichar-pq.js'), path.join(repo, 'backend', 'src', 'vendor', 'verichar-pq.js'));
    execFileSync('sh', [path.join(repo, 'scripts', 'publish-static-site.sh')]);
    const out = path.join(repo, 'site-publish');
    for (const f of ['hurdles/index.html', 'hurdles.html', 'HURDLES_AND_ANSWERS.md', 'verichar-whitepaper-v0.9.3.md']) {
      assert.ok(fs.existsSync(path.join(out, f)), f);
    }
    for (const v of ['0.9.1', '0.9.2', '0.9.3']) {
      const pdf = fs.readFileSync(path.join(out, `verichar-whitepaper-v${v}.pdf`));
      assert.equal(pdf.subarray(0, 5).toString(), '%PDF-', `v${v} is a real PDF`);
    }
    fs.rmSync(tmp, { recursive: true, force: true });
  });
});
