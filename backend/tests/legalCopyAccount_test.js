'use strict';

// Legal copy for the December 2026 hardening pass, and the Account & Privacy Settings page.
// Copy is a DRAFT pending licensed counsel review; these tests only stop it from silently
// disappearing or contradicting the code.

const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');

const ROOT = path.join(__dirname, '..', '..');
const read = (f) => fs.readFileSync(repoFile(f), 'utf8');

describe('legal copy: privacy (BIPA, zero-knowledge vault) and terms (non-custodial, 0% fee, IRC § 170)', () => {
  it('privacy discloses that no biometric data is collected (Illinois BIPA, 740 ILCS 14)', () => {
    const html = read('privacy.html');
    assert.match(html, /Biometric information \(Illinois BIPA\)/);
    assert.match(html, /740 ILCS 14/);
    assert.match(html, /only inside your own device/);
    assert.match(html, /attestation “none”/);
    assert.doesNotMatch(html, /We have no user accounts or passwords/, 'no longer true: accounts exist');
  });
  it('privacy describes the zero-knowledge vault and what is stored', () => {
    const html = read('privacy.html');
    for (const re of [/zero-knowledge vault/i, /PBKDF2-SHA-256 with 600,000 rounds/, /scrypt/, /cannot decrypt it/, /Twilio/, /AES-256-GCM/]) assert.match(html, re);
  });
  it('mandatory passcode + 2FA is scoped to charity, vendor and enterprise; donor giving stays frictionless', () => {
    const privacy = read('privacy.html'); const terms = read('terms.html'); const account = read('account.html');
    assert.match(privacy, /mandatory for charity, vendor and enterprise accounts/);
    assert.match(privacy, /Donor giving stays frictionless/);
    assert.match(terms, /Charity, vendor and enterprise accounts must use a passcode and 2-step verification/);
    // The account page's SEO meta description (144-155 chars) no longer carries the 2FA scope; privacy and terms still do, and the doesNotMatch below still guards against an all-roles claim.
    for (const html of [privacy, terms, account]) assert.doesNotMatch(html, /2-step verification[^.]*(for )?(all|every) roles?/i);
  });
  it('privacy and terms disclose consent-gated, private delivery GPS + photo metadata for vendors and charities', () => {
    const privacy = read('privacy.html'); const terms = read('terms.html');
    assert.match(privacy, /id="delivery-location"/);
    assert.match(privacy, /Consent first/);
    assert.match(privacy, /precise location \(GPS coordinates\)/);
    assert.match(privacy, /photo’s metadata/);
    assert.match(privacy, /solely<\/b> to verify/);
    assert.match(privacy, /never shown on public pages/);
    assert.match(privacy, /domestic-violence shelters/);
    assert.match(privacy, /never in the background/);
    assert.match(privacy, /No biometric data leaves your device<\/b> \(Illinois BIPA, 740 ILCS 14\)/);
    assert.match(terms, /must consent to sharing the precise location \(GPS\)/);
    assert.match(terms, /never in the background/);
    assert.match(terms, /street addresses are never published/);
    assert.match(terms, /no biometric data ever leaves it \(Illinois BIPA, 740 ILCS 14\)/);
  });
  it('terms state non-custodial / no control, 0% platform fee, and the IRC § 170 tax-advisor note', () => {
    const html = read('terms.html');
    for (const re of [/never hold, control, or have the ability to move/, /money transmitter/, /<b>No control\.<\/b>/, /0% platform fee/, /Internal Revenue Code § 170/, /completed gift/, /qualified tax advisor/, /CancelAfter/]) assert.match(html, re);
  });
});

describe('Account & Privacy Settings page (/account)', () => {
  const html = read('account.html');
  const js = read('assets/verichar-account.js');
  it('has no inline script; every script is first-party and pinned with SRI', () => {
    assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/);
    for (const m of html.matchAll(/<script ([^>]*)>/g)) assert.match(m[1], /^src="\/assets\/[^"]+" integrity="sha384-/);
    assert.match(html, /verichar-key-vault\.js/);
    assert.match(html, /<meta name="robots" content="noindex, ?nofollow">/);
  });
  it('never sends a secret: bodies pass the vault server-safe check; only text is written to the DOM', () => {
    assert.match(js, /Vault\.assertServerSafe\(body\)/);
    assert.doesNotMatch(js, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function/);
    // localStorage holds only the non-secret pending Xaman marker (kind, challenge id, account id,
    // Xaman links, expiry) so a phone browser can finish after returning from Xaman.
    assert.doesNotMatch(js, /localStorage\.setItem\([^)]*(token|requestSecret|secret|passcode)/i, 'no secret in browser web storage');
    for (const m of js.matchAll(/localStorage\.setItem\(([^;]*)\);/g)) assert.match(m[1], /^PENDING_XAMAN_KEY, JSON\.stringify\(\{ kind: p\.kind, challengeId: p\.challengeId,/, 'localStorage writes only the pending Xaman marker');
    assert.equal((js.match(/localStorage\.setItem/g) || []).length, 1);
    assert.match(js, /credentials: 'include'/);
    assert.match(js, /x-verichar-csrf/);
  });
  it('is published at /account and linked from the giving, charity, vendor and enterprise pages', () => {
    const publish = read('scripts/publish-static-site.sh');
    assert.match(publish, /account\/index\.html/);
    assert.match(publish, /verichar-key-vault\.js/);
    assert.match(publish, /verichar-pq\.js/);
    for (const f of ['donate.html', 'charity.html', 'vendor.html', 'enterprise.html']) assert.match(read(f), /href="\/account"/, f);
  });
  it('charity and vendor pages send the account session header on sensitive calls', () => {
    for (const f of ['charity.html', 'vendor.html']) {
      assert.match(read(f), /credentials: 'include'/, f);
      assert.match(read(f), /x-verichar-csrf/, f);
      assert.match(read(f), /account_security_required:/, f);
    }
    // H2: the charity's vault key is registered with a wallet signature (Xaman), not a bare session,
    // and it is hybrid post-quantum (ML-KEM-768 + P-256).
    assert.match(read('charity.html'), /mlKemPublicKey: pub\.mlKemPublicKey, keyProtection: 'zk_vault', via: 'xaman'/);
  });
});
