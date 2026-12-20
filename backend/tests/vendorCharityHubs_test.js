'use strict';

// Vendor + charity hubs (Dec 2026): the same sidepanel + centered-tab layout as enterprise.html.
// Desktop: sticky sidepanel with five views. Mobile: compact header, pill tabs and a slide-over drawer.
// Static checks only; the headless-Chrome run under the real CSP lives outside the repo.

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');

const ROOT = path.join(__dirname, '..', '..');
const read = (f) => fs.readFileSync(repoFile(f), 'utf8');
const pages = { vendor: read('vendor.html'), charity: read('charity.html') };
const TABS = {
  vendor: ['overview', 'deliveries', 'shipping', 'profile', 'security'],
  charity: ['overview', 'deliveries', 'shipments', 'profile', 'security'],
};
const inlineScripts = (src) => [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
const fnSource = (src, name) => {
  const start = src.indexOf('function ' + name + '(');
  assert.ok(start >= 0, name + ' exists');
  let depth = 0;
  for (let i = src.indexOf(') {', start) + 2; i < src.length; i += 1) {
    if (src[i] === '{') depth += 1;
    if (src[i] === '}') { depth -= 1; if (depth === 0) return src.slice(start, i + 1); }
  }
  throw new Error('unbalanced ' + name);
};

for (const [name, src] of Object.entries(pages)) {
  describe(name + ' hub shell', () => {
    it('has a desktop sidepanel and a mobile pill tablist, each with the five views', () => {
      assert.match(src, /<aside[^>]*id="side"/);
      assert.match(src, /id="snav"[^>]*>|role="tablist"[^>]*id="snav"/);
      assert.match(src, /role="tablist"[^>]*aria-orientation="vertical"[^>]*id="snav"/);
      assert.match(src, /role="tablist"[^>]*id="mtabs"/);
      for (const t of TABS[name]) {
        assert.match(src, new RegExp('id="t-' + t + '"'), 'sidepanel tab ' + t);
        assert.match(src, new RegExp('id="mt-' + t + '"'), 'mobile tab ' + t);
        const panel = src.match(new RegExp('<section[^>]*id="tab-' + t + '"[^>]*>'));
        assert.ok(panel, 'panel ' + t);
        assert.match(panel[0], /role="tabpanel"/);
        assert.match(panel[0], new RegExp('aria-labelledby="t-' + t + '"'));
      }
      assert.equal((src.match(/<section[^>]*data-hub[^>]*>/g) || []).length, 5, 'exactly five hub panels');
    });

    it('selects tabs accessibly: aria-selected, keyboard (arrows/Home/End) and URL hash sync', () => {
      const sel = fnSource(src, 'selectTab');
      assert.match(sel, /aria-selected/);
      assert.match(sel, /hidden/);
      assert.match(src, /'ArrowDown'/);
      assert.match(src, /'ArrowRight'/);
      assert.match(src, /'Home'/);
      assert.match(src, /'End'/);
      assert.match(src, /hashchange/);
      assert.match(src, /data-goto-tab/);
    });

    it('mobile drawer is a modal that closes on Escape, the close button or the backdrop and returns focus', () => {
      assert.match(src, /id="navOpen"/);
      assert.match(src, /id="navScrim"/);
      assert.match(src, /aria-modal/);
      const close = fnSource(src, 'closeNav');
      assert.match(close, /focus\(/, 'focus returns to the opener');
      assert.match(src, /'Escape'/);
      assert.match(src, /'Tab'/, 'focus trap inside the open drawer');
    });

    it('keeps the layout tokens: 244px sidepanel, 1100px workspace, 44px touch targets, reduced motion', () => {
      assert.match(src, /244px/);
      assert.match(src, /max-width:1100px/);
      assert.match(src, /@media \(max-width:\s*960px\)/);
      assert.match(src, /min-height:44px/);
      assert.match(src, /prefers-reduced-motion/);
    });

    it('stays Testnet-only with the Mainnet-off chip and a way back to verichar.net', () => {
      assert.match(src, /Mainnet off/);
      assert.match(src, /XRPL Testnet/);
      assert.match(src, /class="back"[^>]*>[^<]*verichar\.net|← verichar\.net/);
    });

    it('has no inline handlers, no CDN scripts, and every inline script compiles', () => {
      assert.doesNotMatch(src, /\son[a-z]+\s*=\s*["']/i, 'no inline event handlers');
      assert.doesNotMatch(src, /<script[^>]+src="https?:/i, 'no third-party scripts');
      for (const m of src.matchAll(/<script[^>]+src="\/assets\/(verichar-[^"]+|qrcode-generator[^"]+)"[^>]*>/g)) {
        assert.match(m[0], /integrity="sha384-/, 'SRI on ' + m[1]);
      }
      const scripts = inlineScripts(src);
      assert.ok(scripts.length >= 1);
      for (const s of scripts) assert.doesNotThrow(() => new vm.Script(s));
    });

    it('escapes server text before it reaches innerHTML', () => {
      assert.match(src, /const esc = /);
    });
  });
}

describe('vendor hub wiring', () => {
  const v = pages.vendor;
  it('loads analytics, shipments and profile with the vendor account session header', () => {
    assert.match(v, /\/v1\/vendor\/analytics/);
    assert.match(v, /\/v1\/vendor\/shipments/);
    assert.match(v, /\/v1\/vendor\/profile/);
    assert.match(v, /credentials: 'include'/);
    assert.match(fnSource(v, 'vapi'), /credentials: 'include'/);
    assert.match(fnSource(v, 'vapi'), /x-verichar-csrf/);
  });
  it('a carrier scan never pays out by itself', () => {
    assert.match(v, /never pays out by itself/);
    assert.match(v, /UPS/);
    assert.match(v, /USPS/);
    assert.match(v, /FedEx/);
  });
  it('defaults payouts to a bank deposit and never forces crypto', () => {
    assert.match(v, /<input type="radio" name="payout" value="bank_offramp" checked>/);
    assert.match(v, /value="paypal"/);
    assert.match(v, /value="xrp_wallet"/);
    assert.match(v, /No crypto required|no crypto needed/i);
  });
  it('saves the profile as exactly the four supported fields with client-side checks', () => {
    const i = v.indexOf("'/v1/vendor/profile'");
    assert.ok(i >= 0);
    assert.match(v, /catalog[\s\S]{0,200}serviceRadiusMiles[\s\S]{0,200}websiteUrl[\s\S]{0,200}preferredPayoutMethod/);
    assert.match(v, /5000/);
    assert.match(v, /https:\/\//);
  });
  it('keeps the camera/GPS consent proof queue and the ZK vault security tab', () => {
    assert.match(v, /id="geoConsent"/);
    assert.match(v, /geolocation/);
    assert.match(v, /id="vaultBar"/);
    assert.match(v, /ML-KEM-768/);
    assert.match(v, /href="\/account"/);
  });
});

describe('charity hub wiring', () => {
  const c = pages.charity;
  it('reads carrier notices and marks them seen; a notice never releases funds', () => {
    assert.match(c, /\/v1\/charity\/delivery-notifications/);
    assert.match(c, /\/seen'/);
    assert.match(c, /only a notice/);
    assert.match(c, /stay locked/);
  });
  it('keeps the green slider and the fresh step-up before a release', () => {
    assert.match(c, /slideComplete/);
    assert.match(c, /function stepUpFresh\(/);
  });
  it('keeps the bio editor with the area-only option, QR (pinned library) and map preview', () => {
    assert.match(c, /\/v1\/charity\/bio/);
    assert.match(c, /id="bioAreaOnly"/);
    assert.match(c, /<script src="\/assets\/qrcode-generator-1\.4\.4\.js" integrity="sha384-/);
    assert.match(c, /google\.com\/maps\/search/);
  });
  it('shows no crypto jargon or raw key material on the charity side', () => {
    const visible = c.replace(/<script[\s\S]*?<\/script>/g, '').replace(/<style[\s\S]*?<\/style>/g, '');
    assert.doesNotMatch(visible, /private key|seed phrase|preimage|ML-KEM|ciphertext/i);
  });
});

describe('render.yaml keeps per-page camera/GPS permission on the hubs', () => {
  const yaml = read('render.yaml');
  for (const p of ['/vendor', '/charity']) {
    it(p + ' allows camera=(self) and geolocation=(self)', () => {
      const blocks = yaml.split(/\n\s*- path: /).filter((b) => b.startsWith(p + '\n'));
      assert.ok(blocks.length >= 1, 'header block for ' + p);
      assert.ok(blocks.some((b) => /camera=\(self\), geolocation=\(self\)/.test(b)), 'camera + geolocation allowed on ' + p);
    });
  }
});
