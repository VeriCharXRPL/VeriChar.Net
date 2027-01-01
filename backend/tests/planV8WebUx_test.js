'use strict';

/**
 * Plan v8 web and UX pass (feature/plan-v8-web-ux): the /whitepaper clean URL, the donor
 * page's reserve and fee notice and Xaman auto-continue, charity bio pages (QR code drawn on
 * the device, Google Maps link, area-only privacy), the vendor page's browser release key
 * and payouts, and no release-condition pool copy on the giving pages.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const { createHash } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');
const { normalizeBio, publicBioView, mapsUrl, CharityBioError } = require('../src/charityBio');

const ROOT = path.join(__dirname, '..', '..');
const read = (f) => fs.readFileSync(repoFile(f), 'utf8');
const sri = (file) => 'sha384-' + createHash('sha384').update(fs.readFileSync(repoFile(file))).digest('base64');
const inlineScript = (html, id) => {
  const m = html.match(new RegExp('<script id="' + id + '">([\\s\\S]*?)<\/script>'));
  assert.ok(m, id);
  return m[1];
};

describe('/whitepaper clean URL', () => {
  it('render.yaml redirects /whitepaper and /whitepaper/ to the canonical white paper page', () => {
    const yaml = read('render.yaml');
    const staticBlock = yaml.split(/\n  - type: web\n/)[1].split('\n  - type: web')[0];
    for (const source of ['/whitepaper', '/whitepaper/']) {
      assert.match(staticBlock, new RegExp('- type: redirect\\n\\s+source: ' + source.replace(/\//g, '\\/') + '\\n\\s+destination: /verichar-whitepaper\\.html'), source);
    }
  });

  it('the publish script writes /whitepaper/index.html that sends readers to /verichar-whitepaper.html', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vc-wp-'));
    const repo = path.join(tmp, 'repo');
    fs.mkdirSync(path.join(repo, 'scripts'), { recursive: true });
    fs.copyFileSync(path.join(ROOT, 'scripts', 'publish-static-site.sh'), path.join(repo, 'scripts', 'publish-static-site.sh'));
    for (const f of fs.readdirSync(ROOT)) {
      if (['.git', 'backend', 'scripts', 'node_modules', 'site-publish'].includes(f)) continue;
      fs.cpSync(repoFile(f), path.join(repo, f), { recursive: true });
    }
    fs.mkdirSync(path.join(repo, 'backend', 'src'), { recursive: true });
    fs.copyFileSync(path.join(ROOT, 'backend', 'src', 'releaseKit.js'), path.join(repo, 'backend', 'src', 'releaseKit.js'));
    fs.copyFileSync(path.join(ROOT, 'backend', 'src', 'keyVault.js'), path.join(repo, 'backend', 'src', 'keyVault.js'));
    fs.mkdirSync(path.join(repo, 'backend', 'src', 'vendor'), { recursive: true });
    fs.copyFileSync(path.join(ROOT, 'backend', 'src', 'vendor', 'verichar-pq.js'), path.join(repo, 'backend', 'src', 'vendor', 'verichar-pq.js'));
    execFileSync('sh', [path.join(repo, 'scripts', 'publish-static-site.sh')]);
    const out = path.join(repo, 'site-publish');
    const stub = fs.readFileSync(path.join(out, 'whitepaper', 'index.html'), 'utf8');
    assert.match(stub, /<meta http-equiv="refresh" content="0; url=\/verichar-whitepaper\.html">/);
    assert.match(stub, /<link rel="canonical" href="https:\/\/verichar\.net\/verichar-whitepaper\.html">/);
    assert.ok(fs.existsSync(path.join(out, 'verichar-whitepaper.html')), 'the target page is published');
    assert.ok(fs.existsSync(path.join(out, 'assets', 'qrcode-generator-1.4.4.js')), 'the QR library is published with the assets');
    fs.rmSync(tmp, { recursive: true, force: true });
  });
});

describe('archived white papers (v0.7-v0.9.2): Markdown is published, old PDF URLs redirect to the current PDF', () => {
  const publishedMarkdown = ['/verichar-whitepaper-v0.7.md', '/verichar-whitepaper-v0.8.md', '/verichar-whitepaper-v0.9.md',
    '/verichar-whitepaper-v0.9.1.md', '/verichar-whitepaper-v0.9.2.md',
    '/archive/whitepapers/README.md',
    '/archive/whitepapers/verichar-whitepaper-v0.7.md', '/archive/whitepapers/verichar-whitepaper-v0.8.md',
    '/archive/whitepapers/verichar-whitepaper-v0.9.md', '/archive/whitepapers/verichar-whitepaper-v0.9.1.md',
    '/archive/whitepapers/verichar-whitepaper-v0.9.2.md'];
  const toArchiveIndex = ['/archive/whitepapers', '/archive/whitepapers/'];
  const toPdf = ['/verichar-whitepaper-v0.7.pdf', '/verichar-whitepaper-v0.9.1.pdf', '/verichar-whitepaper-v0.9.2.pdf',
    '/archive/whitepapers/verichar-whitepaper-v0.7.pdf'];
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

  for (const file of ['render.yaml', 'render-static.yaml']) {
    it(`${file} does not redirect archived white paper Markdown to the current paper, sends the archive folder to its index, and 301-redirects every old PDF URL to /verichar-whitepaper-v0.9.3.pdf`, () => {
      const yaml = read(file);
      for (const source of publishedMarkdown) {
        assert.doesNotMatch(yaml, new RegExp('source: ' + esc(source) + '\n'), `${file}: ${source} must be served, not redirected`);
      }
      for (const [sources, destination] of [[toArchiveIndex, '/archive/whitepapers/README.md'], [toPdf, '/verichar-whitepaper-v0.9.3.pdf']]) {
        for (const source of sources) {
          assert.match(yaml, new RegExp('- type: redirect\\n\\s+source: ' + esc(source) + '\\n\\s+destination: ' + esc(destination) + '\\n'), `${file}: ${source}`);
        }
      }
      // The current paper and its PDF are never redirect sources.
      for (const current of ['/verichar-whitepaper.html', '/verichar-whitepaper-v0.9.3.pdf', '/verichar-whitepaper-v0.9.3.md']) {
        assert.doesNotMatch(yaml, new RegExp('source: ' + esc(current) + '\\n'), `${file}: ${current}`);
      }
    });
  }
});

describe('donor page (donate.html): Plan v8 giving copy and Xaman Testnet flow', () => {
  const html = read('donate.html');
  const script = inlineScript(html, 'vc-donate');

  it('shows the 0.2 XRP owner reserve per locked gift and the burned network fee before the donor prepares a gift', () => {
    const note = html.match(/<div class="msg" role="note" id="reserveNote"[\s\S]*?<\/div>/);
    assert.ok(note, 'reserve notice in the give view');
    assert.match(note[0], /<b>0\.2 XRP<\/b>/);
    assert.match(note[0], /0\.2 XRP for each gift that is still locked/);
    assert.match(note[0], /burns a tiny network fee/);
    assert.match(note[0], /no one, including VeriChar, receives it/);
    assert.match(note[0], /https:\/\/xrpl\.org\/docs\/concepts\/accounts\/reserves/);
    assert.ok(html.indexOf('id="reserveNote"') < html.indexOf('id="prepare"'), 'shown before Prepare my gift');
  });

  it('moves on by itself after the Xaman signature (status socket on wss://xumm.app only), keeping the manual button', () => {
    assert.match(script, /function watchXaman\(p\)/);
    assert.ok(html.includes('<script src="/assets/verichar-xaman-watch.js" integrity="' + sri('assets/verichar-xaman-watch.js') + '">'));
    assert.ok(read('assets/verichar-xaman-watch.js').includes("/^wss:\\/\\/xumm\\.app\\//.test(url)"));
    assert.match(script, /window\.VeriCharXamanWatch\(url,/);
    assert.ok(script.includes("if (typeof m.signed === 'boolean') { w.close(); if (active()) finish(p, { attempts: 6 }); }"));
    assert.match(script, /id="finishBtn">I’ve signed, continue/);
    assert.match(read('render.yaml'), /connect-src [^\n]*wss:\/\/xumm\.app/, 'the site CSP allows the read-only status socket');
  });

  it('opens charity pages at /donate?charity=<id> with a device-drawn QR code (pinned library) and a Maps link', () => {
    const m = html.match(/<script src="\/assets\/qrcode-generator-1\.4\.4\.js" integrity="(sha384-[A-Za-z0-9+/=]+)"><\/script>/);
    assert.ok(m, 'QR library is loaded from this site');
    assert.equal(m[1], sri('assets/qrcode-generator-1.4.4.js'));
    assert.match(script, /api\('\/v1\/public\/charities\/' \+ encodeURIComponent\(id\)\)/);
    assert.match(script, /params\.get\('charity'\)/);
    assert.match(script, /c\.mapsUrl/);
    assert.match(script, /This charity keeps its exact address private/);
  });

  it('the vendored QR library draws an SVG QR code in a plain browser context', () => {
    const sandbox = {};
    sandbox.window = sandbox;
    vm.runInNewContext(read('assets/qrcode-generator-1.4.4.js'), sandbox);
    const q = sandbox.qrcode(0, 'M');
    q.addData('https://verichar.net/donate?charity=3f1c1a52-6b7e-4c1d-9a51-0d2b6f7e8a90');
    q.make();
    const svg = q.createSvgTag({ cellSize: 4, margin: 2, scalable: true, alt: { text: 'QR code that opens this charity page' } });
    assert.match(svg, /^<svg[\s\S]*<\/svg>$/);
    assert.ok(q.getModuleCount() >= 25);
  });

  it('keeps the existing giving hooks: release kit pinned, Xaman and manual wallets, refund with Xaman', () => {
    assert.match(html, /<script src="\/assets\/verichar-release-kit\.js" integrity="sha384-/);
    assert.match(html, /data-method="xaman"/);
    assert.match(html, /data-method="manual"/);
    assert.match(script, /refund-xaman/);
  });
});

describe('no release-condition pool copy on the giving pages', () => {
  for (const page of ['donate.html', 'charity.html', 'vendor.html']) {
    it(page, () => {
      const text = read(page);
      assert.doesNotMatch(text, /\bpool\b|refill/i, 'each need keeps its own escrow, gift tag, and refund date');
    });
  }
});

describe('charity portal (charity.html): page bio with area-only privacy', () => {
  const html = read('charity.html');
  const script = inlineScript(html, 'vc-charity');
  it('offers the bio form with an area-only switch that hides and clears the street and ZIP', () => {
    assert.match(html, /<form id="bioForm"/);
    assert.match(html, /id="bioAreaOnly"/);
    assert.match(html, /The street address and ZIP are not saved at all/);
    assert.match(script, /api\('\/v1\/charity\/bio', \{ method: 'POST', auth: true, body: \{ bio \} \}\)/);
    assert.match(script, /if \(!areaOnly\) \{ bio\.street = f\.street\.value; bio\.postalCode = f\.postalCode\.value; \}/);
  });
  it('unlocks the charity half from the account key vault (passcode or Face ID / fingerprint), never a pasted key', () => {
    assert.match(script, /Vault\.unlockWithPasscode\(/);
    assert.match(script, /Kit\.relockCharityHalf\(\{ kit, charityPrivateKeyJwk: key\.privateKeyJwk, vendorKey \}\)/);
    assert.match(script, /Kit\.charityDevice\.unlock\(\)/, 'older device-bound gifts stay releasable');
    assert.doesNotMatch(script, /seed:|<textarea[^>]*key/i);
  });
});

describe('vendor page (vendor.html): release key, delivery details, payouts', () => {
  const html = read('vendor.html');
  const script = inlineScript(html, 'vc-vendor');
  it('loads the same pinned release kit as the donor and charity pages', () => {
    const m = html.match(/<script src="\/assets\/verichar-release-kit\.js" integrity="(sha384-[A-Za-z0-9+/=]+)"><\/script>/);
    assert.ok(m);
    assert.equal(m[1], sri('backend/src/releaseKit.js'));
    assert.ok(html.indexOf('verichar-release-kit.js') < html.indexOf('<script id="vc-vendor">'));
  });
  it('registers the vendor key from the browser with Xaman (no command line) from the account key vault', () => {
    assert.match(html, /<section id="keyView"/);
    assert.match(script, /await vaultPublicKey\(\)/);
    assert.match(script, /body: \{ role: 'vendor', publicKeyJwk: pub\.publicKeyJwk, mlKemPublicKey: pub\.mlKemPublicKey, keyProtection: 'zk_vault', via: 'xaman' \}/);
    assert.match(script, /\/v1\/custody\/release-key-requests\/\$\{k\.requestId\}\/finish/);
  });
  it('adds where and notes to the proof as a fingerprinted record (kept on the device)', () => {
    assert.match(html, /id="deliveredWhere"/);
    assert.match(html, /id="deliveredNote"/);
    assert.match(script, /kind: 'verichar\/delivery-details'/);
    assert.match(script, /evidence\.push\(\{ kind: 'other', sha256:/);
  });
  it('watches the release queue and opens a ready payout only on this device', () => {
    assert.match(html, /<section id="releaseView"/);
    assert.match(script, /'\/v1\/custody\/release-queue\?vendor=' \+ encodeURIComponent\(addr\)/);
    assert.match(script, /setInterval\(\(\) => \{ if \(!document\.hidden\) \{ loadQueue\(\); recheckNeed\(\); \} \}, 30000\)/);
    assert.match(script, /Kit\.vendorDevice\.unlock\(\)/);
    assert.match(script, /Kit\.recoverFulfillmentAsVendor\(/);
    assert.doesNotMatch(script, /api\([^)]*Fulfillment/, 'the payout secret is never sent to VeriChar');
  });
});

describe('charity bio (charityBio.js)', () => {
  const full = { about: 'Beds and meals.', street: '100 Harbor Rd', city: 'Waukegan', region: 'IL', postalCode: '60085' };
  it('keeps the full address when the charity chooses it', () => {
    const b = normalizeBio(full, { nowMs: 0 });
    assert.equal(publicBioView({ id: 'x', name: 'Harbor', bio: b }).location.place, '100 Harbor Rd, Waukegan, IL 60085');
  });
  it('area-only drops the street and ZIP before saving, and the map link searches only the area', () => {
    const b = normalizeBio({ ...full, areaOnly: true }, { nowMs: 0 });
    assert.deepEqual([b.street, b.postalCode, b.city, b.region, b.areaOnly], ['', '', 'Waukegan', 'IL', true]);
    assert.equal(mapsUrl(b), 'https://www.google.com/maps/search/?api=1&query=Waukegan%2C%20IL');
  });
  it('never shows a street for an area-only record, even an older one that still has it', () => {
    const view = publicBioView({ id: 'x', name: 'Safe House', bio: { ...full, areaOnly: true } });
    assert.doesNotMatch(JSON.stringify(view), /Harbor Rd|60085/);
    assert.equal(view.location.place, 'Waukegan, IL');
  });
  it('refuses markup, unknown fields, non-https websites, and missing city or state', () => {
    for (const [input, code] of [
      [{ city: '<script>', region: 'IL' }, 'invalid_bio_city'],
      [{ city: 'A', region: 'IL', email: 'x' }, 'invalid_bio_field'],
      [{ city: 'A', region: 'IL', website: 'javascript:alert(1)' }, 'invalid_bio_website'],
      [{ region: 'IL' }, 'bio_city_required'],
      [{ city: 'A' }, 'bio_region_required'],
      [{ city: 'A', region: 'IL', areaOnly: 'yes' }, 'invalid_bio_areaOnly'],
    ]) {
      assert.throws(() => normalizeBio(input), (e) => e instanceof CharityBioError && e.code === code, code);
    }
  });
});
