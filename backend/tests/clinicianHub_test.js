'use strict';

// Clinician hub (Wave 4, Phase 2): sidepanel + centered five-tab layout (same design system as enterprise, vendor and charity),
// built to the zero-PHI / HIPAA / MHMDA rules in the medical portal spec. Static checks only; the headless-Chrome run under the real
// CSP and Permissions-Policy lives outside the repo.

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');

const ROOT = path.join(__dirname, '..', '..');
const read = (f) => fs.readFileSync(repoFile(f), 'utf8');
const html = read('clinician.html');
const yaml = read('render.yaml');
const pageSecurity = require('../scripts/update-page-security.js');
const TABS = ['overview', 'vouchers', 'credentials', 'payouts', 'security'];
const inlineScripts = (src) => [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
const style = (html.match(/<style>([\s\S]*?)<\/style>/) || [])[1] || '';
const panel = (name) => {
  const start = html.indexOf('<section class="tab" id="tab-' + name + '"');
  assert.ok(start >= 0, 'panel ' + name);
  const next = html.indexOf('<section class="tab"', start + 10);
  const end = next > 0 ? next : html.indexOf('<footer class="foot"', start);
  return html.slice(start, end);
};
const headerValue = (p, name) => {
  const m = new RegExp('- path: ' + p.replace(/[*/.]/g, '\\$&') + '\\n\\s+name: ' + name + '\\n\\s+value: "?([^"\\n]+)"?').exec(yaml);
  return m && m[1];
};
const markup = html.replace(/<script[\s\S]*?<\/script>/g, '');
const inputs = [...markup.matchAll(/<input\b[^>]*>/g)].map((m) => m[0]);
const attr = (tag, a) => { const m = new RegExp('\\s' + a + '="([^"]*)"').exec(tag); return m && m[1]; };

describe('clinician hub shell (sidepanel + five tabs)', () => {
  it('has a 244px desktop sidepanel and a mobile pill tablist, each with the five views', () => {
    assert.match(html, /<aside[^>]*id="side"/);
    assert.match(html, /role="tablist"[^>]*aria-orientation="vertical"[^>]*id="snav"/);
    assert.match(html, /role="tablist"[^>]*id="mtabs"/);
    assert.match(style, /\.app\{display:grid;grid-template-columns:244px minmax\(0,1fr\)/);
    for (const t of TABS) {
      assert.match(html, new RegExp('id="t-' + t + '"'), 'sidepanel tab ' + t);
      assert.match(html, new RegExp('id="mt-' + t + '"'), 'mobile tab ' + t);
      const p = html.match(new RegExp('<section[^>]*id="tab-' + t + '"[^>]*>'));
      assert.ok(p, 'panel ' + t);
      assert.match(p[0], /role="tabpanel"/);
      assert.match(p[0], new RegExp('aria-labelledby="t-' + t + '"'));
    }
    assert.equal((html.match(/<section[^>]*data-hub[^>]*>/g) || []).length, 5, 'exactly five hub panels');
    assert.deepEqual([...html.matchAll(/id="t-([a-z]+)" data-tab/g)].map((m) => m[1]), TABS);
  });

  it('centers a single workspace (max 1100px), with a gold active marker and count badges', () => {
    assert.match(style, /\.main\{[^}]*max-width:1100px[^}]*margin:0 auto/);
    assert.match(style, /\.snav \[role=tab\]\[aria-selected="true"\]::before\{[^}]*background:var\(--champ2\)/);
    assert.match(style, /\.nb\{/);
    for (const t of ['vouchers', 'credentials']) assert.match(html, new RegExp('id="nb-' + t + '"'));
  });

  it('selects tabs accessibly: aria-selected, roving tabindex, arrows/Home/End and URL hash sync', () => {
    const script = inlineScripts(html)[0];
    assert.match(script, /setAttribute\('aria-selected'/);
    assert.match(script, /x\.tabIndex = on \? 0 : -1/);
    for (const k of ['ArrowDown', 'ArrowRight', 'ArrowUp', 'ArrowLeft', 'Home', 'End']) assert.ok(script.includes("'" + k + "'"), k);
    assert.match(script, /hashchange/);
    assert.match(script, /history\.replaceState/);
    assert.match(script, /data-goto-tab|gotoTab/);
    assert.match(html, /<a class="skip" href="#main">/);
  });

  it('has a focus-trapped slide-over drawer on mobile that closes on Escape, close button, backdrop and tab click', () => {
    assert.match(html, /id="navOpen"[^>]*aria-controls="side"[^>]*aria-expanded="false"/);
    assert.match(html, /id="navClose"[^>]*aria-label="Close navigation"/);
    assert.match(html, /id="navScrim"/);
    const script = inlineScripts(html)[0];
    assert.match(script, /e\.key === 'Escape'/);
    assert.match(script, /setAttribute\('aria-modal', 'true'\)/);
    assert.match(script, /e\.key !== 'Tab'/);
    assert.match(script, /navReturn\.focus\(\)/);
    assert.match(script, /\$\('#navScrim'\)\.addEventListener\('click'/);
    assert.match(script, /if \(inDrawer\) \{ closeNav\(false\)/);
    assert.match(style, /@media \(max-width:960px\)\{[\s\S]*\.side\{position:fixed[^}]*visibility:hidden/);
    assert.match(style, /\.mtabs \[role=tab\]\{[^}]*min-height:44px/);
  });

  it('meets 44px touch targets on phones for buttons, links, fields, tabs, checkboxes and radios', () => {
    const mobile = style.slice(style.indexOf('@media (max-width:960px){'));
    assert.match(mobile, /button\.btn,a\.btn,button\.btn\.sm,a\.btn\.sm,\.pill\{min-height:44px\}/);
    assert.match(mobile, /input,select\{font-size:16px;min-height:44px\}/);
    assert.match(mobile, /\.snav \[role=tab\]\{min-height:46px\}/);
    assert.match(mobile, /\.side \.health,\.side \.back,\.side \.sbtn\{min-height:44px\}/);
    assert.match(mobile, /\.side \.brand\{min-height:44px/);
    assert.match(style, /\.chk\{[^}]*min-height:44px/);
    assert.match(style, /\.radios label\{[^}]*min-height:44px/);
    assert.match(style, /\.iconbtn\{[^}]*width:44px;height:44px/);
    assert.match(style, /\.more\{|\.more\{flex:none;display:grid;place-items:center;width:44px;height:44px/);
    assert.match(style, /details\.drawer>summary\{[^}]*min-height:44px/);
  });

  it('has a sign-in / account-session panel and a clearly labelled sample preview (nothing sent)', () => {
    const script = inlineScripts(html)[0];
    assert.match(html, /id="signinCard"/);
    assert.match(html, /href="\/account"/);
    assert.match(script, /credentials: 'include'/);
    assert.match(script, /'x-verichar-csrf'/);
    assert.match(script, /'verichar\.accountSession\.v1'/);
    assert.match(html, /id="pvOn"[^>]*>Preview with sample data/);
    assert.match(html, /Fictional clinic and fictional vouchers\. Nothing is sent, saved or signed\./);
    assert.match(script, /Sample only: nothing was sent/);
    assert.match(html, /id="signOut"/);
    assert.match(html, /← verichar\.net/);
    assert.match(html, /XRPL Testnet/);
    assert.match(html, /Mainnet off/);
  });
});

describe('clinician hub: STRICT ZERO-PHI hard boundaries', () => {
  it('has no file input, no photo upload, no capture attribute, no camera/video/audio/canvas', () => {
    assert.doesNotMatch(html, /type\s*=\s*["']?file/i);
    assert.doesNotMatch(html, /\bcapture\s*=/i);
    assert.doesNotMatch(html, /accept\s*=\s*["']image/i);
    assert.doesNotMatch(html, /<(video|audio|canvas|object|embed|iframe)\b/i);
    assert.doesNotMatch(html, /FileReader|new File\(|\.files\b|FormData|multipart/);
  });

  it('never touches geolocation, getUserMedia, camera, microphone or any device-sensor API', () => {
    assert.doesNotMatch(html, /navigator\.geolocation/);
    assert.doesNotMatch(html, /geolocation/i);
    assert.doesNotMatch(html, /getUserMedia|mediaDevices|enumerateDevices|MediaRecorder|ImageCapture/);
    assert.doesNotMatch(html, /DeviceMotion|DeviceOrientation|Sensor\(|navigator\.(bluetooth|usb|serial|hid)/);
    assert.doesNotMatch(html, /watchPosition|getCurrentPosition/);
  });

  it('has no textarea and no free-text patient fields (name, DOB, MRN, diagnosis, ICD-10, CPT, notes)', () => {
    assert.doesNotMatch(html, /<textarea/i);
    assert.doesNotMatch(html, /contenteditable/i);
    const phi = /patient|beneficiar|client|first.?name|last.?name|full.?name|dob|birth|age\b|ssn|mrn|record|diagnos|icd|cpt|hcpcs|procedure|condition|symptom|medication|rx\b|insurance|member|policy|notes?\b|comment|address|zip|phone|email|photo|image|selfie|lat|lng|gps|location/i;
    assert.ok(inputs.length > 0);
    for (const tag of inputs) {
      for (const a of ['id', 'name', 'placeholder', 'aria-label', 'autocomplete']) {
        const v = attr(tag, a);
        if (v && a !== 'autocomplete') assert.doesNotMatch(v, phi, a + ' of ' + tag);
      }
      assert.ok(!/autocomplete="(name|given-name|family-name|bday|email|tel|street-address|postal-code)"/.test(tag), tag);
    }
  });

  it('allows only these inputs: voucher code, signature hex, practice-profile fields, the fixed certifications, category and payout radios', () => {
    const ok = [];
    for (const tag of inputs) {
      const type = attr(tag, 'type') || 'text';
      const id = attr(tag, 'id') || '';
      ok.push(type + ':' + id);
    }
    assert.deepEqual(ok.filter((x) => !/^radio:(pay-(bank|paypal|xrp))$/.test(x)), ['text:voucherCode', 'checkbox:certNoBill', 'checkbox:certNoConflict', 'checkbox:certNoPhi', 'text:sigKey', 'text:sigVal', 'text:npiInput', 'text:profDisplay', 'text:profLegal', 'text:profTax', 'checkbox:profNoConflict', 'checkbox:profNoBilling']);
    assert.equal(ok.filter((x) => x.startsWith('radio:pay-')).length, 3);
    assert.match(inlineScripts(html)[0], /CATEGORIES\.map\(\(c\) => '<label for="cat-'/, 'category radios are rendered from the fixed list');
    assert.match(html, /id="voucherCode"[^>]*autocomplete="off"/);
    assert.match(html, /id="voucherCode"[^>]*spellcheck="false"/);
    assert.match(html, /id="voucherCode"[^>]*maxlength="80"/);
  });

  it('rejects PHI-looking text in the voucher box: strict code format, cleared and never echoed', () => {
    const script = inlineScripts(html)[0];
    assert.match(script, /const CODE_RE = \/\^\(\?:vc1:\)\?\(\[0-9a-f\]\{8\}-/);
    assert.match(script, /function phiLooking\(/);
    assert.match(script, /input\.value = ''; showMsg\(msg, 'err', 'That looks like personal or health information/);
    // run the real guard
    const src = script.slice(script.indexOf('function phiLooking('));
    const fn = src.slice(0, src.indexOf('\n  }\n') + 4);
    const ctx = {}; vm.createContext(ctx); vm.runInContext(fn, ctx);
    for (const bad of ['Jane Q Public', '123-45-6789', '04/12/1988', '1988-04-12', 'E11.9 diabetes', 'jane@example.com', 'johnny second filling']) assert.equal(ctx.phiLooking(bad), true, bad);
    assert.equal(ctx.phiLooking('3f9c2b7e-5a41-4d8e-9b6c-1e7a0d4f8c25.a1b2c3d4e5f60718293a4b5c6d7e8f90'), false);
    assert.equal(ctx.phiLooking('3f9c2b7e-5a41-4d8e-9b6c-1e7a0d4f8c25.a1b2 c3d4 e5f6 0718 293a 4b5c 6d7e 8f90'), false, 'a spaced printed code is not PHI');
  });

  it('accepts printed-card spaces and dashes in the code part (stripped before hashing and sending, like the server)', () => {
    const script = inlineScripts(html)[0];
    assert.match(script, /const raw = normalizeCodeInput\(input\.value\);/);
    assert.match(html, /Spaces and dashes inside the code are ignored/);
    const src = script.slice(script.indexOf('function normalizeCodeInput('));
    const fn = src.slice(0, src.indexOf('\n  }\n') + 4);
    const reSrc = script.match(/const CODE_RE = (\/.*\/);/)[1];
    const ctx = {}; vm.createContext(ctx); vm.runInContext(fn + '\nthis.CODE_RE = ' + reSrc + ';', ctx);
    const id = '3f9c2b7e-5a41-4d8e-9b6c-1e7a0d4f8c25'; const r = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
    const forms = [id + '.' + r, id + '.' + r.replace(/(.{8})/g, '$1-').slice(0, -1), id + '.' + r.replace(/(.{4})/g, '$1 ').trim(), '  ' + (id + '.' + r).toUpperCase() + ' ', 'vc1:' + id + '.' + r.replace(/(.{8})/g, '$1 - ').trim()];
    for (const f of forms) { const m = ctx.CODE_RE.exec(ctx.normalizeCodeInput(f)); assert.ok(m, f); assert.deepEqual([m[1], m[2]], [id, r], f); }
    // the id keeps its dashes (the server requires them); a code with the id's dashes removed is still refused
    assert.equal(ctx.CODE_RE.test(ctx.normalizeCodeInput(id.replace(/-/g, '') + '.' + r)), false);
    // the same normalization the server applies to the code part
    const care = require('../src/careVouchers');
    assert.equal(care.normalizeCode(r.replace(/(.{8})/g, '$1-').slice(0, -1)), r);
  });

  it('stores nothing: no localStorage, no cookies, redemption secret kept in memory and cleared', () => {
    const script = inlineScripts(html)[0];
    assert.doesNotMatch(script, /localStorage|document\.cookie|indexedDB|caches\./);
    assert.match(script, /sessionStorage\.getItem\(SESSION_KEY\)/);
    assert.match(script, /addEventListener\('pagehide'/);
    assert.doesNotMatch(script, /console\.(log|info|debug|warn|error)/, 'never log voucher codes');
  });

  it('is built from fixed lists: service categories are an enum and behavioral health stays off', () => {
    const script = inlineScripts(html)[0];
    for (const c of ['pediatric_dental_exam', 'vision_screening_exam', 'eyeglasses_pair', 'primary_care_visit', 'nutrition_consult', 'behavioral_health_session']) assert.ok(script.includes("'" + c + "'"), c);
    assert.match(script, /\['behavioral_health_session', 'Behavioral health session', 'off'\]/);
    assert.match(script, /\(c\[2\] === 'off' \? ' disabled' : ''\)/);
    // excluded categories have no enum value
    assert.doesNotMatch(script, /substance|laborator|imaging|reproductive|gender|hiv|genetic/i);
  });
});

describe('clinician hub: vouchers, week-timed attestation and the care-voucher contract (careApi.js / careVouchers.js)', () => {
  const v = panel('vouchers');
  const care = require('../src/careVouchers');
  const careApiSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'careApi.js'), 'utf8');
  const script = inlineScripts(html)[0];
  const fnText = (from, until) => { const s = script.indexOf(from); return script.slice(s, script.indexOf(until, s)); };

  it('has the salted voucher code entry; its commitment helper equals careVouchers.commitmentFor byte for byte', async () => {
    assert.match(v, /id="voucherCode"/);
    assert.match(script, /const DOMAIN = 'verichar\/care-voucher\/v1'/);
    assert.equal(care.VOUCHER_DOMAIN, 'verichar/care-voucher/v1');
    assert.match(script, /crypto\.subtle\.digest\('SHA-256'/);
    assert.match(v, /kept in memory only and is never saved or logged/);
    const src = fnText('const hex = ', '  // NPI check digit');
    const ctx = { DOMAIN: care.VOUCHER_DOMAIN, TextEncoder, Uint8Array, crypto: require('node:crypto').webcrypto };
    vm.createContext(ctx);
    const commitmentOf = vm.runInContext(src + '; commitmentOf', ctx);
    const id = '3f9c2b7e-5a41-4d8e-9b6c-1e7a0d4f8c25'; const code = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
    assert.equal(await commitmentOf(id, code), care.commitmentFor(id, code));
  });

  it('shows the server-set ISO week only: no week picker, no date inputs, never a date of service', () => {
    assert.match(v, /id="weekNow"/);
    assert.doesNotMatch(html, /id="weekSel"/);
    assert.match(v, /VeriChar never records a date of service/);
    assert.doesNotMatch(html, /type="(date|datetime-local|time|month|week)"/);
    assert.match(script, /function isoWeek\(/);
    assert.match(script, /'-W' \+ pad\(w\)/);
    const src = script.slice(script.indexOf('function isoWeek('));
    const fn = src.slice(0, src.indexOf('\n  }\n') + 4);
    const ctx = { pad: (n) => String(n).padStart(2, '0') }; vm.createContext(ctx); vm.runInContext(fn, ctx);
    assert.equal(ctx.isoWeek(new Date(Date.UTC(2026, 11, 12))), '2026-W50');
    assert.equal(ctx.isoWeek(new Date(Date.UTC(2026, 0, 1))), '2026-W01');
    assert.equal(ctx.isoWeek(new Date(Date.UTC(2027, 0, 1))), '2026-W53');
  });

  it('shows a fixed, non-editable attestation template (verichar/care-attest/v1) and a fixed category list', () => {
    assert.equal(care.ATTEST_TEMPLATE, 'verichar/care-attest/v1');
    assert.match(v, /Fixed statement \(verichar\/care-attest\/v1\)/);
    assert.match(v, /This statement cannot be edited\./);
    assert.match(v, /id="catRadios" role="radiogroup"/);
    for (const code of care.CATEGORY_CODES) assert.ok(script.includes("['" + code + "'"), code);
    assert.match(script, /\['behavioral_health_session', 'Behavioral health session', 'off'\]/);
  });

  it('carries the three fixed attestation certifications word for word, and both buttons start disabled', () => {
    const decode = (s) => s.replace(/&amp;/g, '&');
    const text = decode(v);
    for (const k of care.CERTIFICATION_KEYS) assert.ok(text.includes(care.CERTIFICATIONS[k]), k);
    assert.deepEqual(Object.keys(care.CERTIFICATIONS).sort(), ['noOtherPayerBilling', 'noPatientInformation', 'noRelatedParty']);
    assert.match(v, /<input type="checkbox" id="certNoBill"/);
    assert.match(v, /<input type="checkbox" id="certNoConflict"/);
    assert.match(v, /<input type="checkbox" id="certNoPhi"/);
    assert.match(v, /id="redeemBtn" disabled>/);
    assert.match(v, /id="attestBtn" disabled>/);
    assert.match(script, /\$\('#redeemBtn'\)\.disabled = m\.length > 0/);
    assert.match(script, /\$\('#attestBtn'\)\.disabled = a\.length > 0/);
    assert.match(script, /if \(missingList\(\)\.length\) return updateSubmit\(\)/);
    assert.match(script, /if \(attestMissing\(\)\.length\) return updateSubmit\(\)/);
    assert.match(script, /if \(e\.loaded && !e\.ok\) m\.push\('credentials in good standing'\)/);
  });

  it('gates redeem on block + code + credentials, and attest on a fully redeemed block + category + all three certifications (real gate logic)', () => {
    const src = fnText('function missingList(', '  function updateSubmit(');
    const state = { block: { serviceCategory: 'pediatric_dental_exam', status: 'open' }, codeInfo: null, cat: null, certs: { '#certNoBill': false, '#certNoConflict': false, '#certNoPhi': false }, elig: { loaded: true, ok: true } };
    const ctx = {
      curBlock: () => state.block, eligibility: () => state.elig, S: state,
      $: (s) => ({ checked: state.certs[s] }),
      document: { querySelector: () => (state.cat ? { value: state.cat } : null) },
    };
    Object.defineProperty(ctx.S, 'codeInfo', { get: () => state._code, configurable: true });
    state._code = null;
    vm.createContext(ctx); vm.runInContext(src, ctx);
    const ml = () => Array.from(ctx.missingList());
    const am = () => Array.from(ctx.attestMissing());
    assert.deepEqual(ml(), ['a valid voucher code']);
    state._code = { id: 'x', r: 'y' };
    assert.deepEqual(ml(), []);
    state.block.status = 'awaiting_attestation';
    assert.deepEqual(ml(), ['an open care block']);
    assert.equal(am().length, 4);
    state.cat = 'vision_screening_exam';
    assert.ok(am().includes('a category that matches the block'));
    state.cat = 'pediatric_dental_exam';
    assert.deepEqual(am(), ['the non-billing certification', 'the no-related-party certification', 'the no-patient-information certification']);
    for (const k of Object.keys(state.certs)) state.certs[k] = true;
    assert.deepEqual(am(), []);
    state.elig = { loaded: true, ok: false };
    assert.deepEqual(am(), ['credentials in good standing']);
  });

  it('shows non-PHI block metadata: category, escrow ID, gift tag and the CancelAfter refund date as UTC', () => {
    assert.match(script, /<dt>Escrow ID<\/dt>/);
    assert.match(script, /<dt>Gift tag<\/dt>/);
    assert.match(script, /<dt>Refund date<\/dt>/);
    assert.match(script, /\(CancelAfter\)/);
    assert.match(script, /<dt>Slots left<\/dt>/);
    const src = script.slice(script.indexOf('function fmtUtc('));
    const fn = src.slice(0, src.indexOf('\n  }\n') + 4);
    const ctx = { pad: (n) => String(n).padStart(2, '0') }; vm.createContext(ctx); vm.runInContext(fn, ctx);
    assert.equal(ctx.fmtUtc('2026-12-29T15:02:15.000Z'), '2026-12-29 15:02:15 UTC');
    assert.equal(ctx.fmtUtc((Date.UTC(2026, 11, 29, 15, 2, 15) / 1000) - 946684800), '2026-12-29 15:02:15 UTC');
    assert.equal(ctx.fmtUtc(null), '—');
  });

  it('calls only the routes careApi.js serves, with the exact request bodies (no invented paths)', () => {
    for (const p of ['/v1/care/config', '/v1/clinician/profile', '/v1/clinician/npi/verify', '/v1/clinician/screening', '/v1/clinician/blocks']) {
      assert.ok(script.includes("'" + p + "'"), p);
      assert.ok(careApiSrc.includes(p), 'careApi.js serves ' + p);
    }
    assert.match(script, /'\/v1\/clinician\/blocks\/' \+ encodeURIComponent\(b\.needId\) \+ '\/redemptions'/);
    assert.match(script, /'\/v1\/clinician\/blocks\/' \+ encodeURIComponent\(b\.needId\) \+ '\/attestation'/);
    assert.match(script, /'\/v1\/clinician\/attestations\/' \+ encodeURIComponent\(s\.id\) \+ '\/finish'/);
    assert.ok(careApiSrc.includes('/redemptions$') && careApiSrc.includes('/attestation$') && careApiSrc.includes('/finish$'));
    assert.match(script, /const body = \{ vouchers: \[\{ voucherId: ci\.id, code: ci\.r \}\] \}/);
    assert.match(script, /const body = \{ certifications: \{ noOtherPayerBilling: true, noRelatedParty: true, noPatientInformation: true \} \}/);
    assert.match(script, /body: \{ signature: \{ public_key: key\.toUpperCase\(\), signature: sig\.toUpperCase\(\) \} \}/);
    assert.match(script, /certifications: \{ noRelatedParty: true, noOtherPayerBilling: true \}/);
    // the placeholder routes of the first draft are gone
    assert.doesNotMatch(script, /\/v1\/clinician\/(redemptions|credentials)/);
    // the live routes added for restore-on-reload and settlements
    assert.match(script, /req\('\/v1\/clinician\/payouts'\)/);
    assert.match(script, /'\/v1\/clinician\/payout-preference', \{ method: 'PATCH', body: \{ preferredPayoutMethod: v \} \}/);
    assert.match(script, /const r = await req\('\/v1\/clinician\/blocks\/' \+ encodeURIComponent\(b\.needId\) \+ '\/attestation'\);/);
    for (const p of ['/v1/clinician/payouts', '/v1/clinician/payout-preference']) assert.ok(careApiSrc.includes(p), 'careApi.js serves ' + p);
    assert.ok(careApiSrc.includes('handleAttestGet') && careApiSrc.includes("request.method === 'GET'"));
    assert.doesNotMatch(script, /statementTemplate|noBillingAttested|attestedWeek/);
    for (const e of ['step_up_required', 'clinician_license_expired', 'clinician_license_inactive', 'clinician_screening_hit', 'clinician_screening_review', 'screening_unavailable', 'screening_stale', 'phi_field_forbidden', 'too_many_bad_codes', 'care_vouchers_disabled', 'bad_signature']) assert.ok(script.includes(e + ':'), e);
  });

  it('maps the backend block, profile and screening views (real mapping functions)', () => {
    const src = fnText('function normBlock(', '  async function loadConfig');
    const ctx = { num: (x) => { const n = Number(x); return Number.isFinite(n) ? n : 0; } }; vm.createContext(ctx); vm.runInContext(src, ctx);
    const base = { needId: 'n1', category: { code: 'primary_care_visit' }, vouchers: 3, redeemed: 1, capUsdCentsPerVoucher: 30000, charity: { id: 'c1', name: 'Harbor Light' }, gift: { escrowId: 'E1', destinationTag: 77, cancelAfter: 800000000 }, completion: null };
    const nb = (o) => ctx.normBlock({ ...base, ...o });
    assert.equal(nb({}).status, 'open');
    assert.equal(nb({}).destinationTag, 77);
    assert.equal(nb({}).charityName, 'Harbor Light');
    assert.equal(nb({ redeemed: 3 }).status, 'awaiting_attestation');
    assert.equal(nb({ redeemed: 3, completion: { status: 'awaiting_signature' } }).status, 'awaiting_signature');
    assert.equal(nb({ redeemed: 3, completion: { status: 'pending' } }).status, 'awaiting_charity');
    assert.equal(nb({ redeemed: 3, completion: { status: 'confirmed' } }).status, 'confirmed');
    assert.equal(nb({ redeemed: 3, completion: { status: 'disputed' } }).status, 'disputed');
    assert.equal(nb({ gift: undefined }).destinationTag, '—');
    const prof = { npi: '1234567893', npiType: 'NPI-2', displayName: 'Riverbend', practiceState: 'WA', taxonomyCodes: ['1223P0221X'], licenses: [{ state: 'WA', profession: 'dentist', status: 'active', expiresOn: '2027-01-01', verifiedAt: '2026-12-01T00:00:00Z' }] };
    const scr = { nppes: { outcome: 'clear', checkedAt: 'T1' }, leie: { outcome: 'clear', checkedAt: 'T2' }, sam_exclusions: null, ofac_sdn: { outcome: 'hit', checkedAt: 'T3' }, state_license: null };
    const c = ctx.mapCred(prof, scr);
    assert.equal(c.npi.status, 'A'); assert.equal(c.npi.enumeration, 'NPI-2'); assert.equal(c.license.status, 'active');
    assert.deepEqual(Array.from(c.screening, (x) => x.dataset + ':' + x.outcome), ['leie:clear', 'ofac_sdn:hit']);
    assert.equal(ctx.mapCred(prof, { ...scr, nppes: null }).npi.status, 'unverified');
    assert.equal(ctx.mapCred(prof, { ...scr, nppes: { outcome: 'hit' } }).npi.status, 'inactive');
    assert.equal(ctx.mapCred({ ...prof, licenses: [] }, scr).license.status, 'none');
  });

  it('has the signing step: hex message to sign, public key and signature inputs, never a seed', () => {
    assert.match(v, /id="signHex"/);
    assert.match(v, /Never paste a seed here/);
    assert.match(script, /\$\('#signHex'\)\.textContent = s\.hex/);
    assert.match(script, /r\.body\.signMessageHex/);
    assert.match(script, /\/\^\(02\|03\|ED\)\[0-9a-f\]\{64\}\$\/i/);
  });

  it('documents the one-command signing helper (npm run care:sign, a real backend script) and pastes its JSON output into both fields', () => {
    assert.match(v, /Sign with one command/);
    assert.match(v, /npm run care:sign -- '&lt;the hex message above&gt;'/);
    assert.match(v, /never prints, logs, saves or sends it/);
    const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));
    assert.equal(pkg.scripts['care:sign'], 'node src/signCareMessage.js');
    assert.ok(fs.existsSync(path.join(__dirname, '..', 'src', 'signCareMessage.js')));
    assert.match(script, /typeof j\.public_key !== 'string' \|\| typeof j\.signature !== 'string'/);
    assert.doesNotMatch(v, /WALLET_SEED=[A-Za-z0-9]{10,}/, 'no real seed in the page');
  });

  it('restores a live attestation after a reload (GET, own block) and only when the block is awaiting its signature', () => {
    assert.match(script, /async function restoreSigning\(\)/);
    assert.match(script, /b\.status !== 'awaiting_signature'/);
    assert.match(script, /a\.status !== 'awaiting_signature' \|\| !r\.body\.signMessageHex/);
    assert.match(script, /renderAll\(\);\n    restoreSigning\(\);/);
    assert.match(script, /renderVouchers\(\); checkCode\(\); restoreSigning\(\);/);
  });
});

describe('clinician hub: credentials, payouts and security tabs', () => {
  it('credentials: NPI Luhn check + CMS NPPES v2.1 status, state license expiry countdown, OIG LEIE + SAM.gov + OFAC screening', () => {
    const c = panel('credentials');
    assert.match(c, /CMS NPPES/);
    assert.match(c, /NPPES NPI Registry \(API v2\.1\)/);
    assert.match(c, /id="npiInput"[^>]*inputmode="numeric"[^>]*maxlength="10"/);
    assert.match(c, /does not by itself show that a provider is licensed or credentialed/);
    assert.match(c, /State license/);
    assert.match(c, /OIG LEIE, SAM\.gov exclusions and OFAC sanctions/);
    assert.match(c, /Fail closed\./);
    const script = inlineScripts(html)[0];
    assert.match(script, /leie: 'OIG LEIE exclusions', sam_exclusions: 'SAM\.gov exclusions', ofac_sdn: 'OFAC sanctions \(SDN\)'/);
    assert.match(script, /'80840' \+ npi/);
    assert.match(script, /d < 30 \? ' warn'/);
    assert.match(script, /d < 0 \? ' bad'/);
    assert.match(script, /Redemption is blocked until a reviewer re-verifies a renewed license/);
    assert.match(script, /lastVerifiedAt/);
    // run the real NPI check
    const src = script.slice(script.indexOf('function npiOk('));
    const fn = src.slice(0, src.indexOf('\n  }\n') + 4);
    const ctx = {}; vm.createContext(ctx); vm.runInContext(fn, ctx);
    assert.equal(ctx.npiOk('1234567893'), true);
    assert.equal(ctx.npiOk('1234567890'), false);
    assert.equal(ctx.npiOk('123456789'), false);
    assert.equal(ctx.npiOk('12345678a3'), false);
    // run the real expiry/eligibility gates
    const e = script.slice(script.indexOf('function daysToExpiry('));
    const ee = e.slice(0, e.indexOf('// ---------- rendering'));
    const st = { cred: null, demo: false };
    const ctx2 = { S: st, signedIn: () => true, SCREEN_LABEL: { leie: 'OIG LEIE exclusions' }, OUTCOME: { hit: ['hit', 'On hold: match'] }, Date, Number, String, Math };
    vm.createContext(ctx2); vm.runInContext(ee, ctx2);
    const day = (n) => new Date(Date.now() + n * 864e5).toISOString().slice(0, 10);
    st.cred = { npi: { status: 'A' }, license: { status: 'active', expiresOn: day(40) }, screening: [{ dataset: 'leie', outcome: 'clear' }] };
    assert.equal(ctx2.eligibility().ok, true);
    st.cred.license.expiresOn = day(-2);
    assert.equal(ctx2.eligibility().ok, false);
    st.cred.license.expiresOn = day(40); st.cred.license.status = 'inactive';
    assert.equal(ctx2.eligibility().ok, false);
    st.cred.license.status = 'active'; st.cred.screening = [{ dataset: 'leie', outcome: 'hit' }];
    assert.equal(ctx2.eligibility().ok, false);
    st.cred.screening = [{ dataset: 'leie', outcome: 'clear' }]; st.cred.npi.status = 'D';
    assert.equal(ctx2.eligibility().ok, false);
  });

  it('payouts (H-3): XRP-only direct non-custodial settlement; the bank_offramp/PayPal/XRP radios are private notes; explicit 0% fee; zero custody; no payout partner or fiat claim', () => {
    const p = panel('payouts');
    assert.match(p, /id="pay-bank" value="bank_offramp" checked/);
    assert.equal((p.match(/ checked>/g) || []).length, 1, 'only one default');
    // The radios are a private note of what the clinician does AFTER the XRP lands in their own wallet.
    assert.match(p, /I will convert to USD myself/);
    assert.match(p, /Your own provider/);
    assert.match(p, /<h2 class="vtitle">Paid in XRP\. 0% fee\.<\/h2>/);
    assert.match(p, /<code>EscrowFinish<\/code> that pays XRP straight to the payee wallet you control/);
    assert.match(p, /no payout partner, runs no dollar payout or fiat off-ramp/);
    assert.match(p, /VeriChar holds no payee account, fiat balance or key for you/);
    assert.match(p, /VeriChar does not operate, refer to or partner with it/);
    for (const bad of [/Paid in dollars/i, /your payout partner/i, /VeriChar-secured/i, /No crypto required/i, /Bank deposit in USD/i, /Zero crypto by default/i, /through your own licensed off-ramp provider/i]) {
      assert.doesNotMatch(html, bad, 'custodial / fiat / payout-partner copy is gone: ' + bad);
    }
    assert.match(p, /id="pay-paypal" value="paypal"/);
    assert.match(p, /id="pay-xrp" value="xrp_wallet"/);
    assert.match(p, /Optional/);
    assert.match(p, /<b>0%<\/b><span>VeriChar fee for clinicians<\/span>/);
    assert.match(p, /<b>0%<\/b><span>VeriChar fee for donors<\/span>/);
    assert.match(p, /burned by the ledger/);
    assert.match(p, /Zero custody: VeriChar never holds funds, fiat or keys/);
    assert.match(p, /Settlements/);
    const sc = inlineScripts(html)[0];
    // saving the rail never re-sends the profile or the legal name
    assert.match(sc, /req\('\/v1\/clinician\/payout-preference', \{ method: 'PATCH', body: \{ preferredPayoutMethod: v \} \}\)/);
    assert.doesNotMatch(sc.slice(sc.indexOf('async function savePayout('), sc.indexOf('// security tab')), /legalName|profileBody, \{/);
    assert.match(sc, /<th>Care block<\/th><th>Week<\/th><th class="n">Amount<\/th><th>Status<\/th><th>Ledger<\/th>/);
    assert.match(sc, /\^https:\\\/\\\/\(testnet\|livenet\)\\\.xrpl\\\.org\\\/transactions\\\//, 'ledger links only to the XRPL explorer');
    assert.doesNotMatch(sc.slice(sc.indexOf('function renderPayouts('), sc.indexOf('async function savePayout(')), /voucher|code/i, 'settlements show no voucher data');
  });

  it('security: passcode + 2-step, hybrid ML-KEM-768 + P-256 vault, 30-minute session, link to /account, no raw keys', () => {
    const s = panel('security');
    assert.match(s, /Passcode and 2-step verification/);
    assert.match(s, /Required for every clinician account/);
    assert.match(s, /ML-KEM-768 \+ P-256/);
    assert.match(s, /30 minutes/);
    assert.match(s, /href="\/account"/);
    assert.match(s, /Raw keys are never shown here/);
    assert.match(s, /Zero custody: no one, including VeriChar, ever holds the funds\./);
    assert.doesNotMatch(inlineScripts(html)[0], /verichar-key-vault|VeriCharKeyVault|privateKey|secretKey/);
  });

  it('states the zero-custody, no-pool, per-need escrow / gift tag / CancelAfter rules on the overview', () => {
    const o = panel('overview');
    assert.match(o, /Zero PHI by design/);
    for (const w of ['Patient names', 'Dates of birth', 'Diagnoses', 'ICD-10 and CPT codes', 'Medical records', 'Photos', 'GPS and location']) assert.ok(o.includes(w), w);
    assert.match(o, /There is no release-condition pool/);
    assert.match(o, /own gift tag \(DestinationTag\)/);
    assert.match(o, /own refund date \(CancelAfter\)/);
    assert.match(html, /XRPL Testnet only\. Zero patient information\./);
    for (const k of ['Active care blocks', 'Vouchers redeemed', 'Pending attestations', 'Total disbursed']) assert.ok(inlineScripts(html)[0].includes(k), k);
  });
});

describe('clinician hub: CSP, Permissions-Policy and static hygiene', () => {
  it('is listed in update-page-security.js and every generated header is current', () => {
    const cfg = pageSecurity.PAGES.find((p) => p.file === 'clinician.html');
    assert.ok(cfg);
    assert.deepEqual(cfg.paths, ['/clinician', '/clinician.html', '/clinician/*']);
    assert.ok(!cfg.sensors, 'no sensors');
    assert.deepEqual(pageSecurity.run({ check: true }), []);
  });

  it('render.yaml has /clinician, /clinician.html and /clinician/* with one strict CSP and a hard-locked Permissions-Policy each', () => {
    const hashes = pageSecurity.inlineScriptHashes(html);
    assert.equal(hashes.length, 1);
    for (const p of ['/clinician', '/clinician.html', '/clinician/*']) {
      const csp = headerValue(p, 'Content-Security-Policy');
      assert.ok(csp, p + ' CSP');
      assert.match(csp, /^default-src 'self'; script-src 'self' 'sha256-[A-Za-z0-9+/=]+'; script-src-attr 'none';/);
      assert.ok(csp.includes(hashes[0]), p + ' pins this page script hash');
      assert.doesNotMatch(csp, /unsafe-inline'[^;]*;\s*script|script-src[^;]*unsafe-inline/);
      assert.match(csp, /connect-src 'self' https:\/\/api\.verichar\.net;/);
      assert.match(csp, /frame-src 'none'; worker-src 'none'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'/);
      assert.doesNotMatch(csp, /xumm|cloudflare|tailwind|youtube/);
      const pp = headerValue(p, 'Permissions-Policy');
      assert.ok(pp, p + ' Permissions-Policy');
      for (const f of ['camera', 'microphone', 'geolocation', 'payment', 'usb', 'serial', 'hid', 'bluetooth', 'browsing-topics']) assert.match(pp, new RegExp('(^|, )' + f + '=\\(\\)'), p + ' ' + f);
      assert.doesNotMatch(pp, /\(self\)/, p + ' never grants camera or geolocation to itself');
      assert.match(headerValue(p, 'X-Robots-Tag'), /noindex/);
    }
    assert.doesNotMatch(read('sitemap.xml'), /clinician/);
    assert.match(html, /<meta name="robots" content="noindex,nofollow">/);
  });

  it('did not loosen any other route: the sensors stay on /vendor and /charity only', () => {
    for (const p of ['/vendor', '/charity']) assert.match(headerValue(p, 'Permissions-Policy'), /^camera=\(self\), geolocation=\(self\)/);
    for (const p of ['/', '/enterprise', '/donate', '/account', '/review', '/how-it-works']) assert.match(headerValue(p, 'Permissions-Policy'), /^camera=\(\), geolocation=\(\)/);
  });

  it('inline script is valid, there are no CDN URLs, no third parties, no inline event handlers', () => {
    const scripts = inlineScripts(html);
    assert.equal(scripts.length, 1);
    assert.doesNotThrow(() => new vm.Script(scripts[0]));
    assert.doesNotMatch(html, /\son[a-z]+\s*=/i, 'no inline event handlers');
    assert.doesNotMatch(html, /<script[^>]*\ssrc=/i, 'no external scripts');
    assert.doesNotMatch(html, /cdn\.|unpkg|jsdelivr|cdnjs|tailwind|googletagmanager|google-analytics/i);
    const urls = [...html.matchAll(/https?:\/\/[^\s"'<>)]+/g)].map((m) => m[0]);
    for (const u of urls) assert.match(u, /^https:\/\/(fonts\.googleapis\.com|fonts\.gstatic\.com|api\.verichar\.net|verichar\.net)/, u);
    assert.doesNotMatch(html, /javascript:/i);
  });

  it('escapes every dynamic value it writes into HTML', () => {
    const script = inlineScripts(html)[0];
    assert.match(script, /const esc = \(v\) =>/);
    // every innerHTML write is built only from esc() output or fixed markup
    const writes = script.split('\n').filter((l) => /innerHTML\s*=/.test(l));
    assert.ok(writes.length >= 10);
    for (const l of writes) {
      assert.match(l, /esc\(|stBadge\(|signedOutHtml\(|unavailHtml\(|= ''|= '<|= S\.|= bl\.map|CATEGORIES\.map|= \[|= row\(|= e\.ok|\.map\(|= parts\.join\(''\)/, l.slice(0, 120)); // parts[] holds only fixed markup and esc() output
    }
    assert.doesNotMatch(script, /document\.write|insertAdjacentHTML|outerHTML\s*=|eval\(|new Function\(/);
    // dynamic API text always goes through esc
    for (const field of ['charityName', 'destinationTag']) assert.match(script, new RegExp('esc\\(b\\.' + field));
    assert.match(script, /esc\(short\(b\.escrowId\)\)/);
    // the esc helper itself
    const src = script.slice(script.indexOf('const esc = '), script.indexOf('\n', script.indexOf('const esc = ')));
    const ctx = {}; vm.createContext(ctx); const esc = vm.runInContext(src + '; esc', ctx);
    assert.equal(esc('<img src=x onerror=alert(1)>"\''), '&lt;img src=x onerror=alert(1)&gt;&quot;&#39;');
  });

  it('uses no first-party key scripts, so there is no SRI to drift (the release key stays in /account)', () => {
    assert.doesNotMatch(html, /integrity=/);
    assert.doesNotMatch(html, /\/assets\/verichar-(pq|key-vault|release-kit)\.js/);
  });
});
