'use strict';

// Locked UX (Dec 2026): mandatory GPS + photo-details consent, vendor live photo + live GPS proof,
// charity green slide-to-confirm with a fresh Face ID / fingerprint / passcode step-up, per-page
// Permissions-Policy, and the docs (white paper + /hurdles) that describe it.

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');

const ROOT = path.join(__dirname, '..', '..');
const read = (f) => fs.readFileSync(repoFile(f), 'utf8');
const vendor = read('vendor.html');
const charity = read('charity.html');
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

describe('vendor drop-off: consent, live photo, live GPS', () => {
  it('asks for explicit consent, a camera-only live photo, and a live location', () => {
    assert.match(vendor, /<input type="checkbox" id="geoConsent"/);
    assert.match(vendor, /<input type="file" id="livePhoto" accept="image\/\*" capture="environment" hidden>/);
    assert.match(vendor, /id="takeDropoffPhoto"/);
    assert.match(vendor, /navigator\.geolocation\.getCurrentPosition\(/);
    assert.match(vendor, /enableHighAccuracy: true[^}]*maximumAge: 0/);
    assert.match(vendor, /crypto\.subtle\.digest\('SHA-256'/);
  });

  it('blocks proof until consent, photo and GPS are all present', () => {
    const ctx = { state: { consent: false, photo: null, gps: null } };
    ctx.$ = () => ({ get checked() { return ctx.state.consent; } });
    vm.createContext(ctx);
    vm.runInContext('var livePhoto, liveGps, consentAt; ' + fnSource(vendor, 'dropoffMissing')
      + '; this.check = (s) => { livePhoto = s.photo; liveGps = s.gps; consentAt = s.consent ? "2026-12-12T00:00:00.000Z" : null; return JSON.stringify(dropoffMissing()); };', ctx);
    assert.equal(JSON.parse(ctx.check(ctx.state)).length, 3);
    ctx.state = { consent: true, photo: { sha256: 'ab' }, gps: null };
    assert.deepEqual(JSON.parse(ctx.check(ctx.state)), ['capture your live location']);
    ctx.state = { consent: false, photo: { sha256: 'ab' }, gps: { latitude: 1 } };
    assert.deepEqual(JSON.parse(ctx.check(ctx.state)), ['agree to share your location and photo details']);
    ctx.state = { consent: true, photo: { sha256: 'ab' }, gps: { latitude: 1 } };
    assert.equal(JSON.parse(ctx.check(ctx.state)).length, 0);
    const click = vendor.slice(vendor.indexOf("$('#signProof').addEventListener('click'"));
    assert.ok(click.indexOf('dropoffMissing()') < click.indexOf('api('), 'checks before any request');
  });
});

describe('API contract (a4cbc7e): location block, error codes, step-up, rotation, wallet binding', () => {
  const account = read('assets/verichar-account.js');
  const donate = read('donate.html');
  it('both portals send the exact consent version and the API location block shape', () => {
    for (const page of [vendor, charity]) {
      assert.match(page, /const GEO_CONSENT = 'verichar\/location-photo-consent\/v1'/);
      assert.doesNotMatch(page, /geo-photo-consent/);
      assert.match(page, /consent: \{ granted: true, version: GEO_CONSENT, acceptedAt: /);
      assert.match(page, /gps: \{ latitude: [a-zA-Z]+\.latitude, longitude: [a-zA-Z]+\.longitude, accuracyMeters: [a-zA-Z]+\.accuracyMeters, capturedAt: [a-zA-Z]+\.capturedAt \}/);
      assert.match(page, /photoMetadataSha256: [a-zA-Z]+\.metaSha256/);
      assert.match(page, /pos\.coords\.accuracy > 0 && pos\.coords\.accuracy <= 10000/);
      for (const code of ['location_consent_required', 'gps_required', 'photo_metadata_required', 'location_invalid', 'location_privacy_unavailable']) {
        assert.match(page, new RegExp('\\n\\s+' + code + ": '"), code);
      }
    }
    assert.match(vendor, /body: \{ evidence, deliveredAt: when\.toISOString\(\), location: locationBody \}/);
    assert.match(fnSource(charity, 'startDecision'), /body\.location = locationBlock\(id\)/);
    assert.match(charity, /data-receiptphoto="\$\{id\}"[^>]*>|capture="environment" data-receiptphoto/);
  });
  it('the charity handles 403 step_up_required on start, finish and the charity-half hand-off', () => {
    assert.match(charity, /\n\s+step_up_required: '/);
    assert.match(fnSource(charity, 'startDecision'), /step_up_required[\s\S]*reCheck\(/);
    assert.match(fnSource(charity, 'finishDecision'), /step_up_required[\s\S]*reCheck\(/);
    assert.match(fnSource(charity, 'releaseFromDevice'), /step_up_required[\s\S]*reCheck\(/);
    assert.match(fnSource(charity, 'passcodeRecheck'), /\/v1\/account\/passcode\/verify/);
    assert.match(fnSource(charity, 'reCheck'), /\/v1\/account\/2fa\/verify/);
    assert.match(fnSource(charity, 'stepUpFresh'), /stepUpFresh === false/);
  });
  it('passcode change with a vault uses the atomic rotate route', () => {
    assert.match(account, /'\/v1\/account\/passcode\/rotate', \{ method: 'POST', body: \{ currentAuthVerifier, authVerifier, kdf, record: next, expectedVersion: v\.vaultVersion \} \}/);
    assert.match(account, /vault_rewrap_required: '/);
  });
  it('donate binds the charity key signer to charity.walletAddress (with fallback)', () => {
    assert.match(donate, /current\.charity\.walletAddress/);
    assert.match(donate, /keys\.charity\.signerAddress !== charityWallet/);
    assert.match(donate, /kit\.verifiedKeys\.charity\.address !== charityWallet/);
    assert.match(donate, /charity_wallet_mismatch: '/);
  });
});

describe('charity receipt: consent, location check, green slider, step-up unlock', () => {
  it('renders an accessible green slider that starts disabled', () => {
    assert.match(charity, /role="slider" tabindex="0" data-slide="\$\{id\}"/);
    for (const a of ['aria-valuemin="0"', 'aria-valuemax="100"', 'aria-valuenow="0"', 'aria-valuetext=', 'aria-disabled="true"', 'aria-label="Slide to confirm']) {
      assert.ok(charity.includes(a), a);
    }
    assert.match(charity, /data-consent="\$\{id\}"/);
    assert.doesNotMatch(charity, /data-decide="confirm"/, 'no one-tap confirm button left');
  });

  it('supports pointer (mouse + touch) and keyboard', () => {
    for (const ev of ['pointerdown', 'pointermove', 'pointerup', 'pointercancel', 'keydown']) assert.ok(charity.includes("'" + ev + "'"), ev);
    for (const k of ['ArrowRight', 'ArrowLeft', 'PageUp', 'Home', 'End', 'Enter']) assert.ok(charity.includes(k), k);
    assert.match(charity, /touch-action:\s*none/);
  });

  it('requires consent and live location, then a fresh unlock, before the wallet statement', () => {
    const done = fnSource(charity, 'slideComplete');
    const iConsent = done.indexOf('consent.checked');
    const iGeo = done.indexOf('geoPermission()');
    const iStep = done.indexOf('stepUp(id)');
    const iPos = done.indexOf('livePosition()');
    const iSign = done.indexOf("startDecision(id, 'confirm'");
    assert.ok(iConsent > 0 && iConsent < iGeo && iGeo < iStep && iStep < iPos && iPos < iSign, 'order: consent, permission, step-up, live GPS, sign');
    const step = fnSource(charity, 'stepUp');
    assert.match(step, /lockVault\(null, \{ quiet: true \}\)/, 'always a fresh unlock');
    assert.match(step, /openVault\(how, passcode, \{ serverStepUp: true, grant \}\)/);
    assert.match(step, /passcodeRecheck\(passcode, grant\)/);
    assert.match(step, /Face ID or fingerprint/);
  });

  it('keeps the exact location private and plain-language', () => {
    assert.match(charity, /encrypted and kept private/);
    const ui = charity.replace(/<script[\s\S]*?<\/script>/g, '');
    assert.doesNotMatch(ui, /private key|preimage|ML-KEM|ciphertext/i);
  });
});

describe('Permissions-Policy: sensors only on /vendor and /charity', () => {
  const yaml = read('render.yaml');
  const rules = [...yaml.matchAll(/- path: (\S+)\n\s+name: Permissions-Policy\n\s+value: "?([^"\n]+)/g)].map((m) => [m[1], m[2]]);
  it('covers every page and opens geolocation/camera only on the two portals', () => {
    assert.ok(rules.length >= 20, 'per-page rules present');
    assert.ok(!rules.some(([p]) => p === '/*'), 'no catch-all rule');
    for (const [p, v] of rules) {
      const portal = /^\/(vendor|charity|verinow|veripro)(\.html|\/\*)?$/.test(p);
      assert.ok(v.includes(portal ? 'geolocation=(self)' : 'geolocation=()'), p + ' geolocation');
      assert.ok(v.includes(portal ? 'camera=(self)' : 'camera=()'), p + ' camera');
      assert.ok(v.includes('microphone=()'), p + ' microphone');
    }
    for (const p of ['/vendor', '/vendor.html', '/vendor/*', '/charity', '/charity.html', '/charity/*', '/donate', '/']) {
      assert.ok(rules.some(([q]) => q === p), p);
    }
  });
});

describe('docs mirror the locked delivery flow', () => {
  const wp = read('verichar-whitepaper.html');
  const hurdles = read('hurdles.html');
  it('white paper', () => {
    for (const s of ['account-bound key vault', 'ML-KEM-768', '2-step verification', 'Donor giving stays frictionless', 'live photo', 'green confirmation bar', 'Face ID / fingerprint']) assert.ok(wp.includes(s), s);
    assert.doesNotMatch(wp, /fulfillment and condition data/);
    assert.doesNotMatch(wp, /charity's device-bound key:/);
  });
  it('/hurdles: oracle answer is Plan v8 and the fee note says the fee is burned', () => {
    const art = /<article class="h" id="who-are-the-oracles">[\s\S]*?<\/article>/.exec(hurdles)[0];
    assert.match(art, />Addressed by design<\/span>/);
    assert.match(art, /Plan v8/);
    assert.doesNotMatch(art, /master key is disabled/);
    assert.equal((hurdles.match(/XRP Ledger destroys \(burns\)/g) || []).length, 4);
  });
});
