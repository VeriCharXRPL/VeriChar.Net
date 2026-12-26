'use strict';

// Offline checks for the VeriNow scaffold (verinow.html + VERINOW_PLAN.md): VeriChar's Emergency
// Relief branch, mirroring the VeriCare scaffold. Eligible applicants, relief categories, public-record
// + official-email verification, the fail-closed gate, the non-negotiable VeriChar invariants, the hub
// shell layout rules, and the integration hooks.

const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');

const ROOT = path.join(__dirname, '..', '..');
const read = (file) => fs.readFileSync(repoFile(file), 'utf8');
const html = read('verinow/verinow.html');
const care = read('vericare/vericare.html');
const plan = read('verinow/VERINOW_PLAN.md');
const self = fs.readFileSync(__filename, 'utf8');
const text = (s) => s.replace(/<style[\s\S]*?<\/style>/g, ' ').replace(/<script[\s\S]*?<\/script>/g, ' ').replace(/<[^>]+>/g, ' ').replace(/&amp;/g, '&').replace(/\s+/g, ' ');
const visible = text(html);
const panel = (id) => {
  const m = html.match(new RegExp('<section class="tab" id="tab-' + id + '"[\\s\\S]*?</section>'));
  assert.ok(m, 'tab panel ' + id);
  return m[0];
};
// Built from pieces so this file never contains the word it forbids.
const FORBIDDEN_HOST = new RegExp(['net', 'lify'].join(''), 'i');
const BANNED_WORDS = new RegExp('\\b(' + ['simul', 'ated'].join('') + '|' + ['simul', 'ation'].join('') + '|' + ['proto', 'type'].join('') + ')\\b', 'i');
const TABS = ['overview', 'applicants', 'categories', 'verification', 'safeguards'];

describe('verinow.html: page shell, robots and accessible tabs', () => {
  it('exists and stays noindex, nofollow until Brianne approves', () => {
    assert.ok(fs.existsSync(repoFile('verinow/verinow.html')));
    assert.match(html, /<meta name="robots" content="noindex, nofollow">/);
    assert.match(html, /<title>VeriNow by VeriChar — Emergency Relief/);
  });

  it('reuses the VeriCare hub shell byte for byte: same stylesheet (palette, typography, 244px sidepanel, mobile rules)', () => {
    const style = (s) => s.match(/<style>[\s\S]*?<\/style>/)[0].replace('VeriNow extras', 'VeriCare extras');
    // The shared VeriCare stylesheet stays byte for byte; VeriNow-only rules may only be appended after it.
    const marker = '/* ---------- VeriNow frontend additions';
    const shared = style(html).split('.sr{position:absolute;')[0];
    assert.ok(style(html).startsWith(style(care).replace(/<\/style>$/, '')), 'shared stylesheet identical to vericare.html');
    assert.equal(shared, style(care).replace(/<\/style>$/, ''), 'no VeriNow edits inside the shared stylesheet');
    void shared;
    assert.match(html, /<img src="\/assets\/logo-mark\.png" alt="">/);
    assert.match(html, /\.app\{display:grid;grid-template-columns:244px minmax\(0,1fr\)/);
    assert.match(html, /\.main\{[^}]*max-width:1100px;margin:0 auto/, 'centered workspace');
  });

  it('has a vertical sidepanel tablist and a mobile tablist over the same five tabpanels', () => {
    assert.match(html, /<div class="snav" role="tablist" aria-orientation="vertical"[^>]*id="snav">/);
    assert.match(html, /<div class="mtabs" role="tablist"[^>]*id="mtabs">/);
    for (const [i, t] of TABS.entries()) {
      for (const p of ['t-', 'mt-']) {
        assert.match(html, new RegExp('<button role="tab" type="button" id="' + p + t + '" data-tab="' + t + '" aria-controls="tab-' + t + '" aria-selected="' + (i === 0) + '" tabindex="' + (i === 0 ? 0 : -1) + '"'), p + t);
      }
      assert.match(html, new RegExp('<section class="tab" id="tab-' + t + '" role="tabpanel" aria-labelledby="t-' + t + '" tabindex="-1"' + (i === 0 ? '>' : ' hidden>')), 'tabpanel ' + t);
    }
    assert.equal((html.match(/role="tabpanel"/g) || []).length, TABS.length + 23, '5 views + 10 inner sub-views + 3 phone-only Overview sub-views + 3 phone-only side-card sub-views + 4 phone-only steps + 3 phone-only Safeguards steps');
    assert.match(html, /ArrowDown: 1, ArrowUp: -1/, 'keyboard navigation (vertical)');
    assert.match(html, /ArrowRight: 1, ArrowLeft: -1/, 'keyboard navigation (horizontal)');
    assert.match(html, /e\.key === 'Home'/);
    assert.match(html, /e\.key === 'End'/);
  });

  it('every inner sub-view tab controls its own tabpanel (single-screen, no long-scrolling walls)', () => {
    const tabs = [...html.matchAll(/<button role="tab" type="button" id="(s-[a-z]+-[a-z]+)" aria-controls="(p-[a-z]+-[a-z]+)"/g)];
    assert.equal(tabs.length, 13, '10 inner sub-views + 3 phone-only Overview sub-views');
    for (const [, id, ctl] of tabs) assert.match(html, new RegExp('role="tabpanel" id="' + ctl + '" aria-labelledby="' + id + '"'), id);
    assert.equal((html.match(/data-seg="/g) || []).length, 3, 'one sub-view switcher per content view');
    // Phone single-screen fit: side cards become phone-only sub-views, Official Email and Status get phone-only steps.
    const phoneTabs = [...html.matchAll(/<button class="monly" role="tab" type="button" id="(s-[a-z]+-[a-z]+)" aria-controls="(p-[a-z]+-[a-z]+)"/g)];
    assert.deepEqual(phoneTabs.map((m) => m[1]), ['s-app-role', 's-cat-examples', 's-ver-status']);
    for (const [, id, ctl] of phoneTabs) assert.match(html, new RegExp('role="tabpanel" id="' + ctl + '" aria-labelledby="' + id + '"'), id);
    assert.equal((html.match(/data-ovseg>/g) || []).length, 1, 'Overview phone sub-view switcher');
    assert.equal((html.match(/data-msteps>/g) || []).length, 3, 'Official Email, Status and Safeguards phone steps');
    for (const id of ['p-sg-custody', 'p-sg-limits', 'p-sg-proof']) assert.match(html, new RegExp('role="tabpanel" id="' + id + '"'), id);
    for (const id of ['p-email-rules', 'p-email-domains', 'p-status-gate', 'p-status-data']) assert.match(html, new RegExp('class="estep" role="tabpanel" id="' + id + '"'), id);
    assert.match(html, /@media \(max-width:960px\)\{\s*html,body\{height:100%;height:100dvh;overflow:hidden/, 'phones: page locked to the viewport');
    assert.doesNotMatch(html, /line-clamp/, 'no clamped (truncated) text');
  });

  it('is CSP-clean: one inline script, no inline handlers, no style attributes, no third-party scripts', () => {
    assert.equal((html.match(/<script\b/g) || []).length, 1);
    assert.match(html, /<script id="vc-verinow">/);
    assert.doesNotMatch(html, /\son[a-z]+="/);
    assert.doesNotMatch(html, /\sstyle="/);
    assert.doesNotMatch(html, /<script[^>]+src=/);
    assert.doesNotMatch(html, /XMLHttpRequest|api\.verichar\.net/);
  });

  it('is the wired relief workspace: onboarding and relief-need forms that call the same-origin /v1/verinow/* API', () => {
    assert.match(html, /<form class="wform" id="onbForm"/);
    assert.match(html, /<form class="wform" id="needForm"/);
    assert.match(html, /<input\b/);
    const script = html.match(/<script id="vc-verinow">([\s\S]*?)<\/script>/)[1];
    assert.match(script, /base: '\/v1\/verinow'/);
    assert.match(script, /window\.fetch\(VERINOW_API\.base \+ route/);
    for (const route of ["'/status'", "'/applicants'", "'/verify-email'", "'/needs'"]) assert.ok(script.includes(route), route);
    // Every network call goes through the same-origin /v1/verinow base; nothing is fetched from another host.
    assert.equal((script.match(/\bfetch\(/g) || []).length, 1);
    assert.doesNotMatch(script, /fetch\(\s*['"]https?:/);
    // POST /v1/verinow/needs: the applicant wallet path needs the X-Charity-Session marker plus the Bearer session token.
    assert.match(script, /'X-Charity-Session': '1', Authorization: 'Bearer ' \+ sessionToken/);
    // The XRP unit price is entered, never derived from dollars at a fixed rate.
    assert.match(html, /<input id="needUnitXrp" name="unitPriceXrp"/);
    assert.match(script, /unitPriceXrp: unitXrp/);
    assert.doesNotMatch(script, /USD_PER_XRP/);
  });

  it('stays fail-closed: the pilot banner follows /v1/verinow/status and actions stay disabled while closed', () => {
    const script = html.match(/<script id="vc-verinow">([\s\S]*?)<\/script>/)[1];
    assert.match(script, /compliance_closed/);
    assert.match(script, /verinow_disabled/);
    assert.match(script, /closed_mainnet/);
    assert.match(html, /data-pilot-action/);
    assert.match(html, /Nothing is sent while the Testnet pilot is closed\./);
  });

  it('SEO single-H1 rule: exactly one <h1> (Overview); every other tab heading is an <h2>', () => {
    assert.equal((html.match(/<h1[\s>]/g) || []).length, 1);
    assert.match(panel('overview'), /<h1>Emergency relief, paid only when it is delivered\.<\/h1>/);
    for (const t of TABS.slice(1)) assert.match(panel(t), /<div class="vhead"><div><p class="eyebrow">[^<]*<\/p><h2>/, t);
  });
});

describe('verinow.html: Emergency Relief parameters', () => {
  it('Overview names VeriNow as the Emergency Relief branch and links the three cards', () => {
    const p = text(panel('overview'));
    for (const s of ['VeriNow · Emergency Relief', 'Eligible Applicants', 'Relief Categories', 'Applicant Verification', 'Zero custody', '0%', 'PREIMAGE-SHA-256', 'EscrowFinish', 'DestinationTag', 'CancelAfter']) assert.ok(p.includes(s), s);
    for (const t of ['applicants', 'categories', 'verification']) assert.match(panel('overview'), new RegExp('data-goto-tab="' + t + '"'));
  });

  it('Eligible Applicants: public officials, emergency managers, FEMA and state/county/municipal agencies, relief 501(c)(3) charities', () => {
    const p = text(panel('applicants'));
    for (const s of ['Public Officials and Emergency Managers', 'FEMA and State, County or Municipal Emergency Agencies', 'Disaster-Relief 501(c)(3) Charities', 'official government email']) assert.ok(p.includes(s), s);
  });

  it('Relief Categories: linemen and power restoration, debris removal, temporary housing / shelter, emergency supplies, related response services, emergency construction and skilled trades', () => {
    const p = text(panel('categories'));
    for (const s of ['Linemen and Utility / Power Restoration', 'Debris Removal', 'Temporary Housing / Shelter', 'Emergency Supplies', 'Related disaster-response vendor services', 'Emergency Construction and Skilled Trades', 'Roofing and tarping, electrical, plumbing, HVAC', 'Heavy equipment and excavation', 'plain USD']) assert.ok(p.includes(s), s);
  });

  it('Applicant Verification: public records cross-check plus official email, fail-closed, locked actions', () => {
    const raw = panel('verification');
    const p = text(raw);
    for (const s of ['Public Records Cross-Check', 'Official Email Verification', 'Application Preview', 'Anything unknown or missing fails closed', 'Personal mailboxes are never accepted']) assert.ok(p.includes(s), s);
    assert.match(raw, /data-gate="relief" data-gate-state="pre-launch"/);
    const locked = [...raw.matchAll(/<button class="btn" type="button"([^>]*)data-locked="relief"/g)];
    assert.equal(locked.length, 2);
    for (const m of locked) assert.match(m[1], /disabled aria-disabled="true"/);
  });

  it('the gate is a frozen constant in source and cannot be opened from the URL or storage', () => {
    assert.match(html, /var VERINOW_GATES = Object\.freeze\(\{ relief: false, mainnet: false \}\);/);
    assert.doesNotMatch(html, /localStorage|sessionStorage|URLSearchParams|location\.search/);
    assert.match(html, /if \(VERINOW_GATES\[id\] !== true\) \{ b\.disabled = true; b\.setAttribute\('aria-disabled', 'true'\); \}/);
  });

  it('proof before payment: itemized invoice, live photo, GPS/photo metadata, 2-of-2 confirmation, named vendor only', () => {
    const p = text(panel('safeguards')) + ' ' + text(panel('overview'));
    for (const s of ['itemized invoice', 'live photo', 'GPS/photo metadata', '2-of-2', 'named vendor', 'one-tap passkey or passcode']) assert.ok(p.includes(s), s);
  });

  it('carries no VeriCare wing copy and none of the banned wording', () => {
    assert.doesNotMatch(html, /VeriCare|Clinical|Dentistry|Veterinary/);
    for (const [f, s] of [['verinow.html', html], ['VERINOW_PLAN.md', plan], ['verinowScaffold_test.js', self]]) assert.doesNotMatch(s, BANNED_WORDS, f);
  });
});

describe('non-negotiable VeriChar invariants in verinow.html and VERINOW_PLAN.md', () => {
  for (const [name, src] of [['verinow.html', visible], ['VERINOW_PLAN.md', plan]]) {
    it(name + ': zero custody, 0% fee, no pool, Plan v8 off-ledger vault (not XLS-65), exact XRPL fees and reserves', () => {
      assert.match(src, /[Zz]ero custody/);
      assert.match(src, /VeriChar can never touch funds/);
      assert.match(src, /0% platform fee|VeriChar charges 0%/);
      assert.match(src, /[Nn]o release-condition pool, ever/);
      assert.match(src, /PREIMAGE-SHA-256/);
      assert.match(src, /AES-256-GCM/);
      assert.match(src, /2-of-2/);
      assert.match(src, /SingleAssetVault/);
      assert.match(src, /XLS-65/);
      assert.match(src, /~0\.00035 XRP/);
      assert.match(src, /350 drops/);
      assert.match(src, /EscrowFinish/);
      assert.match(src, /0\.00001 XRP/);
      assert.match(src, /1 XRP base reserve/);
      assert.match(src, /0\.2 XRP owner reserve per open escrow/);
      assert.match(src, /burned by the ledger|\*\*burned \(destroyed\) by the ledger\*\*/);
      assert.match(src, /DestinationTag/);
      assert.match(src, /CancelAfter/);
      assert.doesNotMatch(src, /VeriChar (holds|takes custody|co-signs the release)/i);
    });
  }

  it('the 350-drop figure is the xrpl.org formula for a 32-byte preimage (330 + 10 per 16 bytes)', () => {
    assert.equal(330 + 10 * Math.ceil(32 / 16), 350);
    assert.match(plan, /330 drops of XRP plus another 10 drops for every 16 bytes in size of the preimage/);
  });
});

describe('mobile and layout guards', () => {
  it('every touch target rule is at least 44x44px and horizontal overflow is guarded', () => {
    assert.match(html, /min-height:44px;min-width:44px/);
    assert.match(html, /\.iconbtn\{[^}]*width:44px;height:44px/);
    assert.match(html, /\.more\{[^}]*width:44px;height:44px/);
    assert.match(html, /\.mtabs \[role=tab\]\{[^}]*min-height:44px;min-width:44px/);
    assert.match(html, /\.seg \[role=tab\]\{[^}]*min-height:44px;min-width:44px/);
    assert.match(html, /\.foot nav a\{[^}]*min-height:44px;min-width:44px/);
    assert.match(html, /html\{[^}]*overflow-x:hidden\}/);
    assert.match(html, /body\{[^}]*max-width:100%;overflow-x:hidden/);
    assert.match(html, /\.ogrid>\*\{min-width:0\}/);
    assert.match(html, /@media \(max-width:960px\)\{\n \.app\{display:block\}/);
    assert.match(html, /<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">/);
  });
});

describe('VeriNow page security (hooks 4.1 and 4.2), publishing and accessibility', () => {
  for (const file of ['render.yaml', 'render-static.yaml']) {
    it(file + ': /verinow, /verinow.html and /verinow/* carry a CSP, a hard-locked Permissions-Policy and X-Robots-Tag noindex', () => {
      const yaml = read(file);
      const rule = (route, name) => { const m = yaml.match(new RegExp('- path: ' + route.replace(/[/*.]/g, (c) => '\\' + c) + '\\n\\s+name: ' + name + '\\n\\s+value: "?([^\\n"]+)')); assert.ok(m, route + ' ' + name); return m[1]; };
      for (const route of ['/verinow', '/verinow.html', '/verinow/*']) {
        const pp = rule(route, 'Permissions-Policy');
        for (const f of ['camera=(self)', 'microphone=()', 'geolocation=(self)']) assert.ok(pp.includes(f), route + ' ' + f);
        const csp = rule(route, 'Content-Security-Policy');
        assert.match(csp, /script-src 'self' 'sha256-[A-Za-z0-9+\/=]+'; script-src-attr 'none'/);
        assert.doesNotMatch(csp, /script-src[^;]*unsafe-inline/);
        assert.match(csp, /connect-src 'self'/);
        assert.match(csp, /frame-src 'none'/);
        assert.match(csp, /frame-ancestors 'none'/);
        assert.equal(rule(route, 'X-Robots-Tag'), 'noindex, nofollow, noarchive');
      }
    });
  }

  it('the page is still not published, not in the sitemap, llms.txt or robots.txt, and not linked (hooks 4.3 to 4.5 stay unapplied)', () => {
    assert.doesNotMatch(read('scripts/publish-static-site.sh'), /verinow/i);
    for (const f of ['sitemap.xml', 'llms.txt', 'robots.txt', 'enterprise.html', 'charity.html', 'vendor.html']) if (fs.existsSync(repoFile(f))) assert.doesNotMatch(read(f), /verinow/i, f);
    // index.html may name VeriNow in the 3-pillar Services card, but must not link or route to the unpublished page.
    const index = read('index.html');
    for (const re of [/href\s*=\s*["'][^"']*verinow/i, /\/verinow\b/i, /verinow\.html/i]) assert.doesNotMatch(index, re, 'index.html ' + re);
  });

  it('brand links have no aria-label that hides the visible text (axe label-content-name-mismatch)', () => {
    const brands = [...html.matchAll(/<a class="brand"[^>]*>/g)].map((m) => m[0]);
    assert.equal(brands.length, 2);
    for (const b of brands) assert.doesNotMatch(b, /aria-label/, b);
  });
});

describe('VERINOW_PLAN.md: hooks, hosting and licensing', () => {
  it('gives the exact publish, security-script and nav hooks', () => {
    assert.match(plan, /cp "\$root\/verinow\/verinow\.html" "\$dest\/verinow\.html"\nmkdir -p "\$dest\/verinow"\ncp "\$root\/verinow\/verinow\.html" "\$dest\/verinow\/index\.html"/);
    assert.match(plan, /scripts\/publish-static-site\.sh/);
    assert.match(plan, /\{ file: 'verinow\/verinow\.html', paths: \['\/verinow', '\/verinow\.html', '\/verinow\/\*'\] \}/);
    assert.match(plan, /node backend\/scripts\/update-page-security\.js --check/);
    for (const p of ['/verinow', '/verinow.html', '/verinow/*']) {
      assert.ok(plan.includes('      - path: ' + p + '\n        name: X-Robots-Tag\n        value: noindex, nofollow, noarchive'), 'X-Robots-Tag ' + p);
    }
    assert.match(plan, /<a class="back" href="\/verinow">VeriNow · pre-launch<\/a>/);
    assert.match(plan, /<a href="\/verinow">VeriNow<\/a>/);
    assert.ok(plan.includes('**Keep §verinow.html§ OUT of §sitemap.xml§ and §llms.txt§**'.replace(/§/g, String.fromCharCode(96))));
    for (const s of ['backend/src/verinowGates.js', 'backend/src/verinowVerification.js', '### 4.6 Wire-up hooks', 'evaluateVeriNowGate(env, network)', 'validateReliefApplicant(record, { now: Date.now() })']) assert.ok(plan.includes(s), s);
  });

  it('records Brianne\'s instruction, the licensing split, and no reference to the hosting provider VeriChar does not use', () => {
    assert.match(plan, /Same exact core logic\. Almost copy paste/);
    assert.match(plan, /Just scaffold\. Like vericare/);
    assert.match(plan, /BUSL-1\.1/);
    assert.match(plan, /Apache-2\.0/);
    for (const [f, s] of [['verinow.html', html], ['VERINOW_PLAN.md', plan]]) assert.doesNotMatch(s, FORBIDDEN_HOST, f);
    assert.match(plan, /Render/);
  });
});

describe('verinow.html: frontend additions (example USD amounts, domain eligibility preview)', () => {
  const cats = panel('categories');
  it('shows six example relief needs in plain USD, each labeled Example, with the XRP equivalent for hover, focus or tap', () => {
    const btns = [...cats.matchAll(/<button class="usd" type="button" aria-expanded="false"><span class="ex">Example<\/span>\$[\d,]+<span class="xr" aria-hidden="true">/g)];
    assert.equal(btns.length, 6, 'one example amount per relief category');
    for (const s of ['Linemen and power restoration', 'Debris removal', 'Temporary housing and shelter', 'Emergency supplies', 'Emergency construction and skilled trades', 'Disaster-response vendor services', 'example rate']) assert.ok(text(cats).includes(s), s);
    assert.match(html, /\.usd:hover \.xr,\.usd:focus \.xr,\.usd\[aria-expanded="true"\] \.xr\{display:inline\}/);
    assert.match(html, /\.usd\{[^}]*min-height:44px;min-width:44px/);
    assert.match(html, /u\.setAttribute\('aria-expanded'/);
  });

  it('temporary housing and shelter names hotels, shelter operators and shelter suppliers, with area-only privacy for sensitive sites', () => {
    const p = text(cats);
    for (const s of ['hotels, temporary housing and shelter operators, and shelter suppliers', 'area only']) assert.ok(p.includes(s), s);
  });

  it('domain eligibility preview: example domain chips, live result, and rules mirroring verinowVerification.js', () => {
    const raw = panel('verification');
    const chips = [...raw.matchAll(/<button class="dchip" type="button" aria-pressed="false" data-kind="(government|charity)" data-domain="([^"]+)" data-official="([^"]+)"/g)];
    assert.equal(chips.length, 7);
    assert.match(raw, /<p class="dres" id="domainResult" role="status" aria-live="polite">/);
    assert.match(html, /\.dchip\{[^}]*min-height:44px;min-width:44px/);
    const v = require('../src/verinowVerification.js');
    const listOf = (name) => v[name];
    for (const d of [...listOf('FREE_MAIL_DOMAINS'), ...listOf('DISPOSABLE_MAIL_DOMAINS')]) assert.ok(html.includes("'" + d + "'"), 'free/disposable ' + d);
    for (const d of listOf('SHARED_DOMAIN_SUFFIXES')) {
      // The one hosting provider VeriChar does not use is built from pieces in the page, as in the backend.
      const pieces = ['net', 'lify.app'];
      const hit = d === pieces.join('') ? html.includes("['" + pieces[0] + "', '" + pieces[1] + "'].join('')") : html.includes("'" + d + "'");
      assert.ok(hit, 'shared ' + d);
    }
    assert.match(html, /fails closed/);
  });

  it('the domain preview agrees with validateReliefApplicant on the official-domain rules', () => {
    const src = html.match(/<script id="vc-verinow">([\s\S]*?)<\/script>/)[1];
    const start = src.indexOf('  var VN_DOMAIN_RE');
    const end = src.indexOf('  var dres =');
    assert.ok(start > 0 && end > start);
    const check = new Function(src.slice(start, end) + '\nreturn checkOfficialDomain;')();
    const v = require('../src/verinowVerification.js');
    const now = Date.parse('2026-12-17T12:00:00Z');
    const cases = [
      ['government', 'oem.example.gov', 'example.gov'],
      ['government', 'usar.example.mil', 'example.mil'],
      ['government', 'ema.other-example.gov', 'example.gov'],
      ['government', 'county.example.us', 'county.example.us'],
      ['government', 'gmail.com', 'example.gov'],
      ['government', 'xn--exmple-cua.gov', 'example.gov'],
      ['charity', 'give.relieforg.example', 'relieforg.example'],
      ['charity', 'gmail.com', 'gmail.com'],
      ['charity', 'relieforg.example', 'pages.dev'],
      ['charity', 'other.example', 'relieforg.example'],
      ['unknown', 'example.gov', 'example.gov'],
    ];
    for (const [kind, domain, official] of cases) {
      const page = check(kind, domain, official).ok;
      let backend;
      if (kind === 'unknown') backend = false;
      else {
        const charity = kind === 'charity';
        const rec = {
          applicantType: charity ? 'relief_charity' : 'county_emergency_agency',
          publicRecord: charity
            ? { source: 'irs_exempt_organizations', matchResult: 'matched', recordId: 'REC-1', ein: '12-3456789', subsectionCode: '03', revoked: false, officialDomain: official }
            : { source: 'gov_public_roster', matchResult: 'matched', recordId: 'REC-1', officialDomain: official },
          officialEmail: { address: 'relief@' + domain, verified: true, method: 'challenge_response' },
          onboarding: { status: 'complete' },
          sanctionsScreening: { result: 'clear', screenedAt: '2026-12-10' },
        };
        backend = v.validateReliefApplicant(rec, { now }).valid;
      }
      assert.equal(page, backend, kind + ' ' + domain + ' / ' + official);
    }
  });
});
