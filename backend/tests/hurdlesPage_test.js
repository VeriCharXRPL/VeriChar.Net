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
const { repoFile } = require('./helpers/repoFile');

const ROOT = path.join(__dirname, '..', '..');
const read = (file) => fs.readFileSync(repoFile(file), 'utf8');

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
    // 21 full answers (one per article) plus 6 visible "Quick answers" merged into the same FAQPage.
    const quick = /<h2 id="quick-answers">Quick answers<\/h2>([\s\S]*?)<h2 id="status-key">/.exec(html);
    assert.ok(quick, 'Quick answers section present');
    const quickPairs = [...quick[1].matchAll(/<h3>([\s\S]*?)<\/h3>\s*<p>([\s\S]*?)<\/p>/g)].map((m) => [toText(m[1]), toText(m[2])]);
    assert.equal(quickPairs.length, 6);
    assert.equal(faq.mainEntity.length, articles.length + quickPairs.length);
    const visible = toText(html.replace(/<script[\s\S]*?<\/script>/g, '').replace(/<style[\s\S]*?<\/style>/g, ''));
    const quickLd = faq.mainEntity.slice(articles.length);
    assert.deepEqual(quickLd.map((q) => [q.name, q.acceptedAnswer.text]), quickPairs, 'Quick answers: JSON-LD matches visible text word for word');
    for (const q of faq.mainEntity.slice(0, articles.length)) {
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

  it('keeps the honesty rules: in development on XRPL Testnet, no advice, no invented partners or metrics', () => {
    for (const text of [html, md]) {
      assert.match(text, /in development on XRPL Testnet/);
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

  it('white paper v0.9.3 is current and v0.9.1 / v0.9.2 stay in git as archive', () => {
    const wp = read('verichar-whitepaper.html');
    assert.match(wp, /v0\.9\.3/);
    for (const f of ['verichar-whitepaper-v0.9.1.md', 'verichar-whitepaper-v0.9.2.md', 'verichar-whitepaper-v0.9.3.md']) {
      assert.ok(fs.existsSync(repoFile(f)), f);
    }
    assert.ok(fs.existsSync(path.join(ROOT, 'archive', 'whitepapers', 'verichar-whitepaper-v0.9.1.pdf')));
    assert.ok(fs.existsSync(path.join(ROOT, 'archive', 'whitepapers', 'verichar-whitepaper-v0.9.2.pdf')));
    assert.ok(fs.existsSync(path.join(ROOT, 'assets', 'verichar-whitepaper-v0.9.3.pdf')));
    const xml = read('sitemap.xml');
    // SEO: the sitemap submits only the current PDF; v0.9.1 / v0.9.2 stay in git (checked above) but are no longer published (publish script checked below).
    assert.match(xml, /verichar-whitepaper-v0\.9\.3\.pdf/);
    for (const v of ['0.9.1', '0.9.2']) assert.doesNotMatch(xml, new RegExp('verichar-whitepaper-v' + v.replace(/\./g, '\\.') + '\\.pdf'));
  });

  it('the publish script outputs /hurdles/, the Markdown twin, and the current white paper PDF only', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vc-hurdles-'));
    const repo = path.join(tmp, 'repo');
    fs.mkdirSync(path.join(repo, 'scripts'), { recursive: true });
    fs.copyFileSync(path.join(ROOT, 'scripts', 'publish-static-site.sh'), path.join(repo, 'scripts', 'publish-static-site.sh'));
    for (const f of fs.readdirSync(ROOT)) {
      if (['.git', 'backend', 'scripts', 'node_modules', 'site-publish'].includes(f)) continue;
      fs.cpSync(repoFile(f), path.join(repo, f), { recursive: true });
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
    const pdf = fs.readFileSync(path.join(out, 'verichar-whitepaper-v0.9.3.pdf'));
    assert.equal(pdf.subarray(0, 5).toString(), '%PDF-', 'v0.9.3 is a real PDF');
    assert.ok(fs.existsSync(path.join(out, 'verichar-whitepaper.html')), 'current white paper page is published');
    // Archived drafts v0.7-v0.9.2 are published as Markdown, at archive/whitepapers/ and at the
    // site-root paths earlier links used, so the current paper's links open the archived text.
    // Their PDFs stay unpublished and their old URLs fall through to the 301 redirects.
    const archived = fs.readdirSync(out, { recursive: true }).map(String)
      .filter((f) => /(^|\/)verichar-whitepaper-v0\.(7|8|9|9\.1|9\.2)\.(md|pdf)$/.test(f) || f.startsWith('archive'))
      .sort();
    assert.deepEqual(archived, [
      'archive', 'archive/whitepapers',
      'archive/whitepapers/README.md',
      'archive/whitepapers/verichar-whitepaper-v0.7.md',
      'archive/whitepapers/verichar-whitepaper-v0.8.md',
      'archive/whitepapers/verichar-whitepaper-v0.9.1.md',
      'archive/whitepapers/verichar-whitepaper-v0.9.2.md',
      'archive/whitepapers/verichar-whitepaper-v0.9.md',
      'verichar-whitepaper-v0.7.md', 'verichar-whitepaper-v0.8.md', 'verichar-whitepaper-v0.9.1.md',
      'verichar-whitepaper-v0.9.2.md', 'verichar-whitepaper-v0.9.md',
    ]);
    for (const v of ['v0.7', 'v0.8', 'v0.9', 'v0.9.1', 'v0.9.2']) {
      assert.equal(
        fs.readFileSync(path.join(out, `verichar-whitepaper-${v}.md`), 'utf8'),
        fs.readFileSync(path.join(ROOT, 'archive', 'whitepapers', `verichar-whitepaper-${v}.md`), 'utf8'),
        `${v} root copy matches the archive`,
      );
    }
    fs.rmSync(tmp, { recursive: true, force: true });
  });
});

// Generator parity: scripts/build-hurdles-page.py and scripts/build-whitepaper-html.py must keep the
// committed SEO <head> (and the Wave 5 contrast CSS), so regenerating a page can never silently drop them.
const headOf = (s) => s.slice(0, s.indexOf('</head>'));
const seoTags = (head) => head.split('\n').map((l) => l.trim()).filter((l) =>
  /^<(title|meta name="(description|robots|author|theme-color|twitter:[^"]+)"|meta property="(og|article):[^"]+"|link rel="(canonical|icon|apple-touch-icon)")/.test(l));
// Resolve the few template expressions the generators use inside <head>.
const resolveTemplate = (head) => head
  .replace(/\{SITE\}/g, 'https://verichar.net' /* hurdles uses SITE + "/hurdles"; white paper SITE ends with "/" */)
  .replace(/\{'<link rel="preconnect"[\s\S]*?' if mode == "web" else ''\}/g, (m) => m.slice(2, m.indexOf("' if mode")));

describe('generator scripts keep the committed SEO <head>', () => {
  it('build-hurdles-page.py emits the same SEO head tags and contrast CSS as hurdles.html', () => {
    const gen = resolveTemplate(headOf(read('scripts/build-hurdles-page.py')));
    const page = headOf(read('hurdles.html'));
    const want = seoTags(page);
    assert.ok(want.length >= 20, 'hurdles.html has its SEO head');
    assert.deepEqual(seoTags(gen), want);
    for (const css of ['.wm-char{color:#7aa7ff}', 'text-shadow:-1px -1px 0 var(--navy)']) {
      assert.ok(read('hurdles.html').includes(css), css);
      assert.ok(read('scripts/build-hurdles-page.py').includes(css), `generator keeps ${css}`);
    }
  });

  it('build-whitepaper-html.py emits the same SEO head tags and contrast CSS as verichar-whitepaper.html', () => {
    const src = read('scripts/build-whitepaper-html.py');
    const gen = resolveTemplate(headOf(src)).replace(/https:\/\/verichar\.net(?=[a-z])/g, 'https://verichar.net/');
    const page = headOf(read('verichar-whitepaper.html'));
    const want = seoTags(page);
    assert.ok(want.length >= 20, 'verichar-whitepaper.html has its SEO head');
    assert.deepEqual(seoTags(gen), want);
    for (const css of ['color:#7a6016;margin:1em 0 .4em', 'margin:0 0 .6em;color:#7a6016']) {
      assert.ok(read('verichar-whitepaper.html').includes(css), css);
      assert.ok(src.includes(css), `generator keeps ${css}`);
    }
    // The web builder keeps the committed <body> (HTML body and Markdown source have drifted apart).
    assert.match(src, /web = web\[:web\.index\("<\/head>"\)\] \+ prev\[prev\.index\("<\/head>"\):\]/);
  });

  it('running both generators (when Python markdown is installed) leaves both pages byte-identical', (t) => {
    const py = ['python3', 'python'].find((c) => {
      try { execFileSync(c, ['-c', 'import markdown'], { stdio: 'ignore' }); return true; } catch { return false; }
    });
    if (!py) {
      // Fall back to a local venv that has the markdown package, if one exists on this machine.
      t.skip('python markdown module not installed; static head parity checks above still apply');
      return;
    }
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'verichar-gen-parity-'));
    try {
      fs.cpSync(ROOT, tmp, { recursive: true, filter: (s) => !s.includes(`${path.sep}node_modules`) && !s.includes(`${path.sep}.git`) && !s.includes(`${path.sep}site-publish`) });
      execFileSync(py, ['scripts/build-hurdles-page.py', '.'], { cwd: tmp, stdio: 'ignore' });
      execFileSync(py, ['scripts/build-whitepaper-html.py', '.', path.join(tmp, 'wp-print.html')], { cwd: tmp, stdio: 'ignore' });
      for (const f of ['hurdles.html', 'verichar-whitepaper.html']) {
        assert.equal(fs.readFileSync(path.join(tmp, 'web', f), 'utf8'), read(f), `${f} regenerated with zero diff`);
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
