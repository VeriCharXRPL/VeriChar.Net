'use strict';

// Offline checks for the VeriCare scaffold (vericare.html + VERICARE_PLAN.md): three wings
// (Clinical Services, Dentistry, Veterinary Services), fail-closed healthcare gates, Zero-PHI,
// the non-negotiable VeriChar invariants, the hub shell layout rules, and the post-merge hooks.

const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');

const ROOT = path.join(__dirname, '..', '..');
const read = (file) => fs.readFileSync(repoFile(file), 'utf8');
const html = read('vericare/vericare.html');
const plan = read('vericare/VERICARE_PLAN.md');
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
const TABS = ['overview', 'clinical', 'dentistry', 'veterinary', 'safeguards'];

describe('vericare.html: page shell, robots and accessible tabs', () => {
  it('exists and stays noindex, nofollow until Brianne and counsel approve', () => {
    assert.ok(fs.existsSync(repoFile('vericare/vericare.html')));
    assert.match(html, /<meta name="robots" content="noindex, nofollow">/);
  });

  it('uses the VeriChar hub shell: logo, palette, typography and the 244px sticky sidepanel', () => {
    assert.match(html, /<img src="\/assets\/logo-mark\.png" alt="">/);
    assert.match(html, /--champ:#e3c16f/);
    assert.match(html, /family=Newsreader:wght@500;600&family=Instrument\+Sans/);
    assert.match(html, /\.app\{display:grid;grid-template-columns:244px minmax\(0,1fr\)/);
    assert.match(html, /\.side\{position:sticky;top:0;height:100vh/);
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
    assert.equal((html.match(/role="tabpanel"/g) || []).length, TABS.length + 8, '5 views + 8 inner sub-views (H-2: no Lab Tests view)');
    assert.match(html, /ArrowDown: 1, ArrowUp: -1/, 'keyboard navigation (vertical)');
    assert.match(html, /ArrowRight: 1, ArrowLeft: -1/, 'keyboard navigation (horizontal)');
    assert.match(html, /e\.key === 'Home'/);
    assert.match(html, /e\.key === 'End'/);
  });

  it('every inner sub-view tab controls its own tabpanel (single-screen, no long-scrolling walls)', () => {
    const tabs = [...html.matchAll(/<button role="tab" type="button" id="(s-[a-z]+-[a-z]+)" aria-controls="(p-[a-z]+-[a-z]+)"/g)];
    assert.equal(tabs.length, 8);
    for (const [, id, ctl] of tabs) assert.match(html, new RegExp('role="tabpanel" id="' + ctl + '" aria-labelledby="' + id + '"'), id);
    assert.equal((html.match(/data-seg="/g) || []).length, 3, 'one sub-view switcher per wing');
  });

  it('is CSP-clean: one inline script, no inline handlers, no style attributes, no third-party scripts, no API calls', () => {
    assert.equal((html.match(/<script\b/g) || []).length, 1);
    assert.match(html, /<script id="vc-vericare">/);
    assert.doesNotMatch(html, /\son[a-z]+="/);
    assert.doesNotMatch(html, /\sstyle="/);
    assert.doesNotMatch(html, /<script[^>]+src=/);
    assert.doesNotMatch(html, /fetch\(|XMLHttpRequest|api\.verichar\.net|<form\b|<input\b|<textarea\b/);
  });
});

describe('vericare.html: the three wings', () => {
  it('Overview compares all three wings with live gate posture, zero custody, 0% fee and Plan v8', () => {
    const p = text(panel('overview'));
    for (const s of ['Clinical Services', 'Dentistry', 'Veterinary Services', 'Locked', 'Pre-launch', 'Zero custody', '0%', 'PREIMAGE-SHA-256', 'EscrowFinish', 'DestinationTag', 'CancelAfter']) assert.ok(p.includes(s), s);
    for (const t of ['clinical', 'dentistry', 'veterinary']) assert.match(panel('overview'), new RegExp('data-goto-tab="' + t + '"'));
  });

  it('Wing 1 Clinical Services: participating hospitals, Doctor Portal (Dr. Portal), Zero-PHI, fail-closed (H-2: no lab tests)', () => {
    const raw = panel('clinical');
    const p = text(raw);
    for (const s of ['Participating Hospitals', 'Doctor Portal (', 'Dr. Portal', 'Zero-PHI', 'zero Protected Health Information (PHI)', 'Fail-Closed — Pending Healthcare Counsel Sign-Off']) assert.ok(p.includes(s), s);
    for (const s of ['Patient names', 'Dates of birth', 'Diagnoses', 'Medical record numbers', 'Lab results', 'Clinical notes']) assert.ok(p.includes(s), 'forbidden PHI listed: ' + s);
    assert.match(p, /Order-free/);
    assert.match(p, /Zero-PHI service-completion attestation/);
    assert.match(p, /Paired with charity confirmation/);
    assert.match(raw, /data-gate="clinical" data-gate-state="closed"/);
    const locked = [...raw.matchAll(/<button class="btn" type="button"([^>]*)data-locked="clinical"/g)];
    assert.equal(locked.length, 2, 'Clinical intake and Dr. Portal only: no Lab order button (H-2)');
    for (const m of locked) assert.match(m[1], /disabled aria-disabled="true"/);
  });

  it('Wing 2 Dentistry: dental professionals, tooth-care services, human-PHI scope, Zero-PHI, fail-closed', () => {
    const raw = panel('dentistry');
    const p = text(raw);
    for (const s of ['Dental Professionals', 'Tooth-Care Services', 'dentists', 'human PHI', 'HIPAA', 'Zero-PHI', 'Fail-Closed — Pending Healthcare Counsel Sign-Off']) assert.ok(p.includes(s), s);
    for (const s of ['Dental charts', 'Radiographs (X-rays)', 'Patient names', 'Dates of birth', 'CDT treatment codes', 'Clinical notes']) assert.ok(p.includes(s), 'forbidden PHI listed: ' + s);
    assert.match(raw, /data-gate="dentistry" data-gate-state="closed"/);
    const locked = [...raw.matchAll(/<button class="btn" type="button"([^>]*)data-locked="dentistry"/g)];
    assert.equal(locked.length, 3);
    for (const m of locked) assert.match(m[1], /disabled aria-disabled="true"/);
  });

  it('Wing 3 Veterinary Services: vet services, vaccinations, groomers, related pet care, no HIPAA / human-PHI drag', () => {
    const raw = panel('veterinary');
    const p = text(raw);
    for (const s of ['Vet Services', 'Pet Vaccinations', 'Groomers', 'Related Pet Care', 'spay/neuter', 'emergency stabilization', 'No HIPAA or human-PHI drag', 'launch sooner', 'Pre-Launch Scaffold']) assert.ok(p.includes(s), s);
    for (const s of ['Zero custody', '0% platform fee', 'No release-condition pool, ever', 'PREIMAGE-SHA-256', 'DestinationTag', 'CancelAfter', 'EscrowFinish']) assert.ok(p.includes(s), s);
    assert.match(raw, /data-gate="veterinary" data-gate-state="pre-launch"/);
    for (const s of ['Categories', 'Onboarding', 'Plan v8 Escrow', 'Provider Onboarding Preview', 'How Plan v8 escrow works for pet care']) assert.ok(p.includes(s), s);
  });

  it('the gates are frozen constants in source and cannot be opened from the URL or storage', () => {
    assert.match(html, /var VERICARE_GATES = Object\.freeze\(\{ clinical: false, dentistry: false, veterinary: false, mainnet: false \}\);/);
    assert.doesNotMatch(html, /localStorage|sessionStorage|URLSearchParams|location\.search/);
    assert.match(html, /if \(VERICARE_GATES\[id\] !== true\) \{ b\.disabled = true; b\.setAttribute\('aria-disabled', 'true'\); \}/);
  });
});

describe('Brianne\'s four approved decisions (Dec 12, 2026) in vericare.html and VERICARE_PLAN.md', () => {
  it('SEO single-H1 rule: exactly one <h1> (Overview); every other tab heading is an <h2> with the same visual class', () => {
    assert.equal((html.match(/<h1[\s>]/g) || []).length, 1);
    assert.match(panel('overview'), /<h1>Care that is funded per need, never held\.<\/h1>/);
    for (const t of TABS.slice(1)) assert.match(panel(t), /<div class="vhead"><div><p class="eyebrow">[^<]*<\/p><h2>/, t);
    assert.match(html, /\.vhead h1,\.vhead h2\{font-size:27px/);
    assert.match(html, /\.vhead h1,\.vhead h2\{font-size:23px\}/);
  });

  it('Decision 1: Dr. Portal is the attestation view inside /clinician (clinician.html), linked, not duplicated', () => {
    const raw = panel('clinical');
    const p = text(raw);
    assert.ok(p.includes('attestation view inside the existing clinician hub'));
    assert.ok(p.includes('adds no clinician forms and no second attestation code'));
    assert.match(raw, /<a class="btn" href="\/clinician">Open the clinician hub →<\/a>/);
    assert.match(panel('overview'), /attestation view inside the clinician hub \(<a href="\/clinician">\/clinician<\/a>\)/);
    assert.ok(fs.existsSync(repoFile('clinician.html')), 'the Wave 4 clinician hub exists');
    assert.doesNotMatch(html, /<form\b|<input\b|attestForm|care-attest/);
    assert.match(plan, /Dr\. Portal is not a second app/);
    assert.match(plan, /attestation view of the existing Wave 4 clinician hub \(\x60clinician\.html\x60, served at \x60\/clinician\x60/);
  });

  it('Decision 2: Dentistry has its own closed dentalCare gate, independent of Clinical Services and careVouchers', () => {
    const p = text(panel('dentistry'));
    assert.ok(p.includes('its own dental-care gate, separate from Clinical Services and from Care Vouchers'));
    assert.ok(p.includes('independent of Clinical Services'));
    assert.match(plan, /Dentistry gets its own closed \x60dentalCare\x60 flag\*\*, separate from \x60careVouchers\x60/);
    assert.match(plan, /VERICARE_DENTAL_TESTNET/);
  });

  it('Decision 3: Veterinary has its own dedicated flag, closed by default and separate from vendor and counsel gates', () => {
    const p = text(panel('veterinary'));
    assert.ok(p.includes('own dedicated veterinary flag, closed by default and separate from vendor Testnet gates and healthcare counsel gates'));
    assert.match(plan, /\x60VERICARE_VET_TESTNET\x60, closed by default, not shared with vendor Testnet gates/);
    assert.match(html, /veterinary = VERICARE_VET_TESTNET/);
  });

  it('Decision 4: two-tier verification (vet clinics need a state veterinary license; groomers never offer medical or rabies services)', () => {
    const p = text(panel('veterinary'));
    for (const s of ['Vet clinics (Tier 1)', 'state veterinary license check', 'Groomers (Tier 2)', 'No state veterinary license, no medical or rabies vaccination services, and no boarding or day care', 'rabies vaccines, given by licensed vet clinics only', 'Never medical or vaccination services, and never boarding or day care', 'Boarding and day care facilities', 'kennel or day care operator license']) assert.ok(p.includes(s), s);
    assert.doesNotMatch(p, /open question for Brianne/);
    assert.match(plan, /### 3\.5 Two-tier veterinary provider verification \(Approved by Brianne, Dec 12, 2026\)/);
    assert.match(plan, /groomer_rabies_vaccination_forbidden/);
  });

  it('VERICARE_PLAN.md marks all four decisions Approved by Brianne (Dec 12, 2026) and documents the exact wire-up hooks', () => {
    assert.equal((plan.match(/\*\*Approved by Brianne \(Dec 12, 2026\)\*\*/g) || []).length, 4);
    for (const s of ['backend/src/vericareGates.js', 'backend/src/vericareVerification.js', '### 4.6 Wire-up hooks', 'evaluateDentalCareGate(env, network)', "require('./vericareGates')", 'validateVetProviderOnboarding(record, { now: Date.now() })', 'DENTAL_COUNSEL_GATE_IDS']) assert.ok(plan.includes(s), s);
    for (const f of ['compliance.js', 'mainnetReadiness.js', 'config.js', 'server.js', 'render.yaml', 'index.html', 'donate.html', 'clinician.html']) assert.ok(plan.includes('\x60' + f + '\x60'), f);
  });
});

describe('non-negotiable VeriChar invariants in vericare.html and VERICARE_PLAN.md', () => {
  for (const [name, src] of [['vericare.html', visible], ['VERICARE_PLAN.md', plan]]) {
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
    assert.equal((330 + 10 * Math.ceil(32 / 16)) / 1e6, 0.00035);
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

describe('compliance fix H-2: Lab Tests are dropped completely (Chuck Norris audit)', () => {
  it('vericare.html offers no lab tests, lab orders or lab view anywhere', () => {
    assert.doesNotMatch(visible, /lab tests?\b|lab orders?\b/i);
    assert.doesNotMatch(html, /p-clin-labs|s-clin-labs|data-locked="clinical"[^>]*>[^<]*<svg[^>]*>[\s\S]{0,120}Lab order/);
    assert.equal((panel('clinical').match(/<button role="tab" type="button" id="s-clin-/g) || []).length, 2, 'Hospitals and Dr. Portal only');
    assert.match(panel('clinical'), /id="s-clin-hospitals"[^>]*aria-selected="true" tabindex="0"/, 'first sub-view is selected and focusable');
    assert.match(panel('clinical'), /id="p-clin-hospitals"[^>]*tabindex="0">/, 'first sub-view panel is visible');
    assert.match(text(panel('clinical')), /Laboratory testing, diagnostic testing and imaging are excluded/);
  });

  it('VERICARE_PLAN.md no longer markets lab tests and records the exclusion', () => {
    assert.doesNotMatch(plan, /\bLab tests, participating hospitals/);
    assert.match(plan, /lab tests are NOT offered/);
    assert.match(plan, /laboratory, diagnostic testing and imaging are permanently excluded/i);
  });

  it('stays consistent with the Wave 4 backend: no lab category exists and the exclusions are listed', () => {
    const care = require('../src/careVouchers');
    for (const x of ['laboratory_testing', 'diagnostic_testing', 'imaging']) {
      assert.ok(care.EXCLUDED_SERVICES.includes(x), x);
      assert.ok(!care.CATEGORY_CODES.includes(x), x + ' is not a category');
    }
    assert.ok(!care.CATEGORY_CODES.some((c) => /lab|diagnostic|imaging/.test(c)));
  });
});

describe('VeriCare page security (hooks 4.1 and 4.2) and accessibility', () => {
  const yaml = read('render.yaml');
  const rule = (route, name) => { const m = yaml.match(new RegExp('- path: ' + route.replace(/[/*.]/g, (c) => '\\' + c) + '\\n\\s+name: ' + name + '\\n\\s+value: "?([^\\n"]+)')); assert.ok(m, route + ' ' + name); return m[1]; };
  it('/vericare, /vericare.html and /vericare/* carry a CSP and a hard-locked Permissions-Policy (camera, microphone, geolocation off)', () => {
    for (const route of ['/vericare', '/vericare.html', '/vericare/*']) {
      const pp = rule(route, 'Permissions-Policy');
      for (const f of ['camera=()', 'microphone=()', 'geolocation=()']) assert.ok(pp.includes(f), route + ' ' + f);
      assert.ok(!/camera=\(self\)|geolocation=\(self\)/.test(pp), route + ' never allows sensors');
      const csp = rule(route, 'Content-Security-Policy');
      assert.match(csp, /script-src 'self' 'sha256-[A-Za-z0-9+\/=]+'; script-src-attr 'none'/);
      assert.doesNotMatch(csp, /unsafe-inline'[^;]*;\s*script-src-attr|script-src[^;]*unsafe-inline/);
      assert.match(csp, /connect-src 'self'/);
      assert.match(csp, /frame-src 'none'/);
      assert.match(csp, /frame-ancestors 'none'/);
      assert.equal(rule(route, 'X-Robots-Tag'), 'noindex, nofollow, noarchive');
    }
  });
  it('the page is still not published, not in the sitemap and not in llms.txt (hooks 4.3 to 4.5 stay unapplied)', () => {
    assert.doesNotMatch(read('scripts/publish-static-site.sh'), /vericare/i);
    for (const f of ['sitemap.xml', 'llms.txt', 'robots.txt']) if (fs.existsSync(repoFile(f))) assert.doesNotMatch(read(f), /vericare/i, f);
  });
  it('brand links have no aria-label that hides the visible text (axe label-content-name-mismatch)', () => {
    const brands = [...html.matchAll(/<a class="brand"[^>]*>/g)].map((m) => m[0]);
    assert.equal(brands.length, 2);
    for (const b of brands) assert.doesNotMatch(b, /aria-label/, b);
  });
});

describe('zero file overlap, hosting and post-merge hooks', () => {
  it('no reference to the hosting provider VeriChar does not use, in any VeriCare file', () => {
    for (const [f, s] of [['vericare.html', html], ['VERICARE_PLAN.md', plan], ['vericareScaffold_test.js', self]]) assert.doesNotMatch(s, FORBIDDEN_HOST, f);
    assert.match(plan, /Render/);
  });

  it('VERICARE_PLAN.md documents all three wings and Dentistry\'s human-PHI / HIPAA fail-closed gate', () => {
    for (const s of ['Wing 1 — Clinical Services', 'Wing 2 — Dentistry', 'Wing 3 — Veterinary Services', 'Doctor Portal (Dr. Portal)', 'lab tests are NOT offered', 'Participating hospitals', 'Dental professionals', 'tooth-care services', 'Vet services', 'pet vaccinations', 'groomers', 'related pet care', 'No HIPAA / human-PHI regulatory drag']) assert.ok(plan.includes(s), s);
    assert.match(plan, /dental care involves human PHI and HIPAA scope/);
    assert.equal((plan.match(/\*\*Fail-closed — pending healthcare counsel sign-off\*\*/g) || []).length, 2, 'Clinical and Dentistry rows');
    for (const s of ['Dental charts', 'Radiographs (X-rays)', 'CDT treatment codes', 'Diagnoses', 'Medical record numbers (MRNs)', 'Lab orders, lab results']) assert.ok(plan.includes(s), s);
    assert.match(plan, /hipaa_non_ba_opinion/);
  });

  it('VERICARE_PLAN.md gives the exact publish, render.yaml, security-script and nav hooks', () => {
    assert.match(plan, /cp "\$root\/vericare\/vericare\.html" "\$dest\/vericare\.html"\nmkdir -p "\$dest\/vericare"\ncp "\$root\/vericare\/vericare\.html" "\$dest\/vericare\/index\.html"/);
    assert.match(plan, /scripts\/publish-static-site\.sh/);
    assert.match(plan, /\{ file: 'vericare\/vericare\.html', paths: \['\/vericare', '\/vericare\.html', '\/vericare\/\*'\] \}/);
    assert.match(plan, /node backend\/scripts\/update-page-security\.js --check/);
    for (const p of ['/vericare', '/vericare.html', '/vericare/*']) {
      assert.ok(plan.includes('      - path: ' + p + '\n        name: X-Robots-Tag\n        value: noindex, nofollow, noarchive'), 'X-Robots-Tag ' + p);
    }
    assert.match(plan, /Content-Security-Policy|CSP/);
    assert.match(plan, /<a class="back" href="\/vericare">VeriCare · pre-launch<\/a>/);
    assert.match(plan, /<a href="\/vericare">VeriCare<\/a>/);
    assert.match(plan, /\*\*Keep \x60vericare\.html\x60 OUT of \x60sitemap\.xml\x60 and \x60llms\.txt\x60\*\*/);
  });

  it('VeriCare is not published, indexed or linked yet (hooks not applied on this branch)', () => {
    assert.doesNotMatch(read('sitemap.xml'), /vericare/i);
    if (fs.existsSync(repoFile('llms.txt'))) assert.doesNotMatch(read('llms.txt'), /vericare/i);
    assert.doesNotMatch(read('robots.txt'), /vericare/i);
  });
});
