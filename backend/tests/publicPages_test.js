'use strict';

// Wave 5 (Mainnet hardening): public pages polish on index.html and donate.html.
// Static checks only: dynamic fail-closed network labels, Plan v8 wording, footer/nav links, 44x44 touch-target
// rules, inline script syntax, and no inline handlers. The headless-Chrome run under the real CSP and
// Permissions-Policy lives outside the repo.

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');

const ROOT = path.join(__dirname, '..', '..');
const read = (f) => fs.readFileSync(repoFile(f), 'utf8');
const index = read('index.html');
const donate = read('donate.html');
const yaml = read('render.yaml');

const inlineScripts = (src) => [...src.matchAll(/<script(?![^>]*\bsrc=)([^>]*)>([\s\S]*?)<\/script>/g)]
  .filter((m) => !/application\/ld\+json/.test(m[1]))
  .map((m) => m[2]);
const styleOf = (src) => (src.match(/<style>([\s\S]*?)<\/style>/) || [])[1] || '';
const markupOf = (src) => src.replace(/<script[\s\S]*?<\/script>/g, '');
// Body of the CSS rule(s) whose selector list contains the given selector text.
const rulesFor = (css, selector) => [...css.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/([^{}]+)\{([^{}]*)\}/g)]
  .filter((m) => m[1].split(',').map((s) => s.trim()).includes(selector))
  .map((m) => m[2]);
const hasMin = (css, selector, prop) => rulesFor(css, selector).some((body) => new RegExp(prop + '\\s*:\\s*(4[4-9]|[5-9]\\d|\\d{3,})px').test(body));
const headerBlocks = (p) => {
  const lines = yaml.split('\n');
  const out = [];
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].trim() === '- path: ' + p) out.push(lines.slice(i, i + 3).join('\n'));
  }
  return out;
};

describe('donate.html: dynamic, fail-closed network labels', () => {
  it('defaults to Testnet in the static markup (works offline and without JavaScript)', () => {
    assert.match(donate, /<title>Give What a Charity Needs \| VeriChar \(XRPL Testnet\)<\/title>/);
    assert.match(donate, /id="netBanner"><b>XRPL Testnet only\.<\/b> Mainnet is disabled and Testnet XRP has no value\./);
    assert.match(donate, /id="netFoot">XRPL Testnet only — Mainnet is disabled\.<\/span>/);
    assert.equal((donate.match(/data-net="address">Your XRPL Testnet address<\/span>/g) || []).length, 2);
    assert.match(donate, /Verified charity · <span data-net="name">Testnet<\/span>/);
  });

  it('drives every visible network label from the live API network value, switching only on exactly "mainnet"', () => {
    assert.match(donate, /let network = 'testnet';/);
    assert.match(donate, /function applyNetwork\(value\) \{\s*network = value === 'mainnet' \? 'mainnet' : 'testnet';/);
    assert.match(donate, /applyNetwork\(r\.body\.network\);/);
    assert.match(donate, /api\('\/v1\/donor\/needs'\)/);
    for (const s of ['document.title = ', "$('#netBanner')", "$('#netFoot')", '[data-net="address"]', '[data-net="name"]', 'renderHealth()']) {
      assert.ok(donate.includes(s), s);
    }
    assert.match(donate, /const netLabel = \(\) => \(isMainnet\(\) \? 'XRPL Mainnet' : 'XRPL Testnet'\);/);
    assert.match(donate, /const explorerName = \(\) => \(isMainnet\(\) \? 'Mainnet' : 'Testnet'\);/);
    assert.match(donate, /'API online · ' \+ netLabel\(\)/);
    assert.match(donate, /Xaman is set to the \$\{esc\(netLabel\(\)\)\} for this gift\./);
    assert.equal((donate.match(/data-net="name">\$\{esc\(explorerName\(\)\)\}<\/span>/g) || []).length, 2, 'need and gift card chips');
    assert.match(donate, /View it on the \$\{esc\(explorerName\(\)\)\} explorer/);
    assert.match(donate, /View on the \$\{esc\(explorerName\(\)\)\} explorer/);
    assert.match(donate, /Your gift on the \$\{esc\(explorerName\(\)\)\} explorer/);
  });

  it('points explorer links at testnet.xrpl.org or livenet.xrpl.org for the network shown', () => {
    assert.match(donate, /function explorerHref\(url\)/);
    assert.match(donate, /u\.hostname = isMainnet\(\) \? 'livenet\.xrpl\.org' : 'testnet\.xrpl\.org'/);
    assert.equal((donate.match(/esc\(explorerHref\(/g) || []).length, 3);
  });

  it('the network helper behaves fail-closed (evaluated in a sandbox)', () => {
    const script = inlineScripts(donate).find((s) => s.includes('function applyNetwork'));
    const start = script.indexOf("  let network = 'testnet';");
    const end = script.indexOf('  // ---------------------------------------------------------------- tabs');
    assert.ok(start > 0 && end > start);
    const mk = () => {
      const els = {};
      const el = (id) => (els[id] = els[id] || { innerHTML: '', textContent: '', className: '' });
      const ctx = {
        document: { title: 'Give What a Charity Needs | VeriChar (XRPL Testnet)', querySelector: (s) => el(s), querySelectorAll: () => [] },
        URL, String,
      };
      vm.createContext(ctx);
      vm.runInContext("const $ = (s) => document.querySelector(s);\nlet healthOk = true;\nconst renderHealth = () => {};\nlet DEFAULT_TITLE = document.title;\n" + script.slice(start, end)
        + '\nthis.t = { applyNetwork, explorerHref, netLabel, explorerName, get network() { return network; } };', ctx);
      return { t: ctx.t, el, ctx };
    };
    for (const v of [undefined, null, '', 'devnet', 'Mainnet', 'MAINNET', 'mainnet ', 1]) {
      const { t, el } = mk();
      t.applyNetwork(v);
      assert.equal(t.network, 'testnet', String(v));
      assert.equal(t.netLabel(), 'XRPL Testnet');
      assert.match(el('#netBanner').innerHTML, /Mainnet is disabled/);
      assert.equal(t.explorerHref('https://testnet.xrpl.org/transactions/AB'), 'https://testnet.xrpl.org/transactions/AB');
    }
    const { t, el, ctx } = mk();
    t.applyNetwork('mainnet');
    assert.equal(t.network, 'mainnet');
    assert.equal(t.netLabel(), 'XRPL Mainnet');
    assert.equal(t.explorerName(), 'Mainnet');
    assert.equal(el('#netBanner').innerHTML, '<b>XRPL Mainnet.</b>');
    assert.equal(el('#netFoot').textContent, 'XRPL Mainnet.');
    assert.equal(ctx.document.title, 'Give What a Charity Needs | VeriChar (XRPL Mainnet)');
    assert.equal(t.explorerHref('https://testnet.xrpl.org/transactions/AB'), 'https://livenet.xrpl.org/transactions/AB');
    assert.equal(t.explorerHref('https://xrpl.org/docs'), 'https://xrpl.org/docs');
    t.applyNetwork(undefined);
    assert.equal(t.network, 'testnet', 'falls back to Testnet');
    assert.equal(ctx.document.title, 'Give What a Charity Needs | VeriChar (XRPL Testnet)', 'falls back to the SEO Testnet title');
  });

  it('never calls the authenticated /v1/config endpoint', () => {
    assert.doesNotMatch(donate, /\/v1\/config/);
  });
});

describe('donate.html: donor-friendly wording, footer, and touch targets', () => {
  it('has no "release secret" jargon and keeps the zero-custody statement', () => {
    assert.doesNotMatch(donate, /release secret/i);
    assert.match(donate, /VeriChar never holds your XRP, your keys, or the key that releases your gift\./);
  });

  it('footer home link points to / (not /index.html) and adds /hurdles; /clinician stays unlinked', () => {
    const foot = donate.slice(donate.indexOf('<footer class="foot">'), donate.indexOf('</footer>'));
    assert.match(foot, /<a href="\/">verichar\.net<\/a>/);
    assert.doesNotMatch(donate, /href="\/index\.html"/);
    assert.match(foot, /<a href="\/hurdles">/);
    assert.doesNotMatch(donate, /clinician/i);
  });

  it('gives every interactive control a >= 44px touch target rule', () => {
    const css = styleOf(donate);
    for (const s of ['button.btn,a.btn', 'a.brand', 'nav.tabs button', 'input,select,textarea', '.linkbtn', 'a[data-bio]', 'footer.foot a,.msg a,.step a,.ev a,p.note a,#bioBody a']) {
      const parts = s.split(',');
      const ok = parts.every((p) => hasMin(css, p, 'min-height') || hasMin(css, s, 'min-height'));
      assert.ok(ok, 'min-height >= 44px for ' + s);
    }
    assert.ok(rulesFor(css, '.linkbtn').some((b) => /display\s*:\s*inline-flex/.test(b)), '.linkbtn back links are inline-flex');
  });

  it('inline scripts parse and there are no inline event handlers', () => {
    const scripts = inlineScripts(donate);
    assert.ok(scripts.length >= 1);
    for (const s of scripts) new vm.Script(s);
    assert.doesNotMatch(markupOf(donate), /\son[a-z]+\s*=\s*["']/i);
  });
});

describe('index.html: network status pill and API status', () => {
  it('has the "Verifiable Charity On-Chain" hero tagline, fail-closed to Testnet in the markup', () => {
    assert.match(index, /<h1 id="netPill" data-net="testnet">Verifiable Charity On-Chain<\/h1>/);
    assert.match(index, /let siteNetwork='testnet';/);
    assert.match(index, /siteNetwork=\(value==='mainnet'&&mainnetEnabled!==false\)\?'mainnet':'testnet';/);
    assert.match(index, /if\(pill\)\{pill\.dataset\.net=siteNetwork;\}/);
    assert.match(index, /Public preview on XRPL Testnet \(no live mainnet donations yet\)/, 'single Testnet disclosure kept in the footer');
  });

  it('reads the live network from the public /v1/donor/needs endpoint, never from /v1/config', () => {
    assert.match(index, /apiEndpoint\('\/v1\/donor\/needs'\)/);
    assert.match(index, /refreshNetwork\(\);/);
    assert.doesNotMatch(index, /\/v1\/config/);
  });

  it('drops the hardcoded "· Testnet" from the footer API status', () => {
    assert.match(index, /apiStatus\.textContent='Backend API: online';/);
    assert.doesNotMatch(index, /Backend API: online · Testnet/);
  });
});

describe('index.html: Plan v8 wording', () => {
  it('removes stale pre-Plan-v8 release wording', () => {
    for (const stale of [/authorized reviewer checks/i, /charity submits proof/i, /oracle checks both/i, new RegExp('Both ora' + 'cles must sign', 'i'), /evidence are reviewed/i]) {
      assert.doesNotMatch(index, stale);
    }
  });

  it('says the vendor proves delivery and the charity confirms', () => {
    assert.match(index, /keeps each gift locked until the vendor proves delivery and the charity confirms it\./);
    assert.match(index, /The vendor proves delivery and the charity confirms it\. The matching cryptographic fulfillment, which the donor’s browser created and sealed into the vault/);
    assert.match(index, /t:'The vendor proves delivery'/);
    assert.match(index, /t:'The charity confirms'/);
    assert.match(index, /There is no release-condition pool, ever/);
  });
});

describe('index.html: navigation and reachability', () => {
  it('links to /donate and /account, and reaches #trans and #sec', () => {
    assert.ok((index.match(/href="\/donate"/g) || []).length >= 1);
    assert.ok((index.match(/href="\/account"/g) || []).length >= 1);
    assert.match(index, /data-go="trans">Transparency<\/button>/);
    assert.match(index, /data-go="sec">Legal &amp; compliance<\/button>/);
    assert.match(index, /<section class="view" id="trans" hidden>/);
    assert.match(index, /<section class="view" id="sec" hidden>/);
    assert.match(index, /if\(h==='trans'\|\|h==='sec'\)show\(h\)/);
    assert.match(index, /window\.addEventListener\('hashchange',showPublicHash\)/);
  });

  it('keeps /clinician hidden and unlinked', () => {
    assert.doesNotMatch(index, /clinician/i);
  });

  it('gives every interactive control a >= 44px touch target rule', () => {
    const css = styleOf(index);
    const need = ['.acct', '.brand', '.iconbtn', '.tab', '.cta', '.ghost', '.acctcard', '.st', '#pClose', '.gbtn', '.model input[type=range]', 'footer a'];
    for (const s of need) {
      const ok = hasMin(css, s, 'min-height') || hasMin(css, s, 'height');
      assert.ok(ok, 'min size >= 44px for ' + s);
    }
    assert.ok(hasMin(css, '.st', 'width') && hasMin(css, '#pClose', 'width'), 'step dots and dialog close are 44px wide');
  });

  it('inline scripts parse and there are no inline event handlers', () => {
    const scripts = inlineScripts(index);
    assert.ok(scripts.length >= 1);
    for (const s of scripts) new vm.Script(s);
    assert.doesNotMatch(markupOf(index), /\son[a-z]+\s*=\s*["']/i);
  });
});

describe('render.yaml: CSP for the public pages, Permissions-Policy unchanged', () => {
  it('keeps camera, geolocation and microphone off on /, /index.html and /donate routes', () => {
    for (const p of ['/', '/index.html', '/donate', '/donate.html', '/donate/*']) {
      const pp = headerBlocks(p).find((b) => b.includes('name: Permissions-Policy'));
      assert.ok(pp, 'Permissions-Policy for ' + p);
      assert.match(pp, /camera=\(\), geolocation=\(\), microphone=\(\)/);
      assert.ok(headerBlocks(p).some((b) => b.includes('name: Content-Security-Policy')), 'CSP for ' + p);
    }
  });
});

describe('index.html: VeriChar Services section', () => {
  it('shows the 3-pillar brand umbrella: VeriChar, VeriNow (with housing and skilled trades), VeriCare; no 4th Housing card; one "in development" framing', () => {
    const sec = index.slice(index.indexOf('<section class="services" id="services"'), index.indexOf('</section>', index.indexOf('<section class="services" id="services"')));
    assert.match(sec, /<h2 class="services-title" id="servicesT">VeriChar Services<\/h2>/);
    assert.deepEqual([...sec.matchAll(/<h3>([^<]+)<\/h3>/g)].map((m) => m[1]), ['VeriChar', 'VeriNow', 'VeriCare']);
    assert.equal((sec.match(/<li class="svc/g) || []).length, 3, 'exactly 3 pillar cards');
    assert.doesNotMatch(sec, /<h3>Housing<\/h3>/);
    assert.doesNotMatch(index, /Upcoming Services vertical/);
    const now = sec.slice(sec.indexOf('<h3>VeriNow</h3>'), sec.indexOf('<h3>VeriCare</h3>')).toLowerCase();
    for (const t of ['Emergency &amp; disaster relief', 'linemen', 'debris removal', 'emergency construction', 'skilled trades', 'emergency/temporary housing', 'Pre-launch']) assert.ok(now.includes(t.toLowerCase()), 'VeriNow: ' + t);
    const care = sec.slice(sec.indexOf('<h3>VeriCare</h3>'));
    assert.match(care, /Care &amp; medical support/);
    assert.match(care, /Pre-launch/);
    assert.match(sec, /<h3>VeriChar<\/h3><span class="svcbadge on">Live on Testnet<\/span>/);
    const css = styleOf(index);
    assert.ok(rulesFor(css, '.svcgrid').some((b) => /grid-template-columns\s*:\s*repeat\(3,/.test(b)), 'desktop 3-column grid');
    assert.doesNotMatch(css, /repeat\(4,minmax\(0,1fr\)\);gap:10px\}\n\.svc\{/);
    assert.equal((sec.match(/in development/g) || []).length, 1);
    assert.match(sec, /<a class="svc-link" href="\/donate">/);
    assert.equal((index.match(/<h1[\s>]/g) || []).length, 1, 'single h1 preserved');
  });

  it('keeps pre-launch VeriCare, VeriNow, and clinician pages unlinked from public discovery files', () => {
    for (const f of ['index.html', 'sitemap.xml', 'llms.txt', 'scripts/publish-static-site.sh']) {
      assert.doesNotMatch(read(f), /href="[^"]*\/(vericare|verinow|clinician)/i, f);
    }
    assert.doesNotMatch(index, /verinow\.html|vericare\.html/i);
  });

  it('gives the Services link a >= 44px touch target and reaches #services on load', () => {
    const css = styleOf(index);
    assert.ok(hasMin(css, '.svc-link', 'min-height'), '.svc-link min-height >= 44px');
    assert.match(index, /href="#services" data-go="home" data-anchor="services">Services<\/a>/);
    assert.match(index, /else if\(h==='services'\)show\('home',\{anchor:'services'\}\)/);
  });
});
