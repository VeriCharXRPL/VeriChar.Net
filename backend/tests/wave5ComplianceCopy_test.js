'use strict';

// Wave 5 compliance (H-2, H-3): offline copy checks for the public Privacy Policy, Terms of Use and the
// Clinician Hub payouts tab. They pin the Wave 4 data-practice disclosures and the XRP-only, non-custodial
// settlement wording, and they make sure the retired custodial / fiat / payout-partner phrases stay gone.

const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');

const ROOT = path.join(__dirname, '..', '..');
const read = (file) => fs.readFileSync(repoFile(file), 'utf8');
const privacy = read('privacy.html');
const terms = read('terms.html');
const clinician = read('clinician.html');
const dataMap = read('PRIVACY_DATA_MAP.md');

describe('H-2: privacy.html discloses the Wave 4 data practices', () => {
  it('describes encrypted carrier tracking numbers: AES-256-GCM, keyed blind index, masked last 4, no plaintext', () => {
    const section = /<h3 id="tracking-numbers">[\s\S]*?<h3 id="clinician-data">/.exec(privacy);
    assert.ok(section, 'tracking numbers subsection');
    for (const re of [/AES-256-GCM/, /HMAC-SHA-256/, /blind index/, /last 4 characters/, /do not store new tracking numbers in plaintext/, /domestic violence shelter/, /only the carrier, the status, times/]) assert.match(section[0], re);
    // the data map agrees: sealed ciphertext, blind index, last-4 column
    for (const col of ['tracking_ciphertext', 'tracking_blind_index', 'tracking_last4']) assert.ok(dataMap.includes(col), col);
  });

  it('describes clinician NPI / license data as provider data only, with zero patient data', () => {
    const section = /<h3 id="clinician-data">[\s\S]*?<h3 id="care-vouchers">/.exec(privacy);
    assert.ok(section, 'clinician subsection');
    for (const re of [/NPI/, /NPPES/, /license/i, /encrypted/, /No patient information is collected, stored or sent/, /diagnosis/, /insurance ID/]) assert.match(section[0], re);
  });

  it('describes care vouchers as zero-PHI and closed (Testnet only, pending counsel)', () => {
    const section = /<h3 id="care-vouchers">[\s\S]*?<h3>What we do not collect<\/h3>/.exec(privacy);
    assert.ok(section, 'care voucher subsection');
    for (const re of [/cannot<\/b> learn who receives care/, /code itself is never stored/, /closed<\/b>/, /Mainnet/, /Testnet only/, /counsel/, /Behavioral health is not available/]) assert.match(section[0], re);
    assert.doesNotMatch(section[0], /HIPAA[- ]compliant|is compliant with HIPAA/i, 'no compliance claim');
  });

  it('retention table has rows for tracking numbers, clinician records and care voucher non-PHI records', () => {
    const keep = /<h2 id="keep">[\s\S]*?<h2 id="cookies">/.exec(privacy)[0];
    for (const re of [/Carrier tracking numbers and shipment records \(encrypted\)/, /Clinician profile, license verification and screening records/, /Care voucher blocks, voucher fingerprints and completion statements \(no patient data; Testnet only\)/]) assert.match(keep, re);
    // matches the data map: shipments follow the gift, not pruned automatically
    assert.match(dataMap, /delivery_shipping_tracking`, `charity_delivery_notifications` \(migration 015\) \| Same as the need they belong to/);
  });

  it('keeps the existing Testnet-only, no-sale and BIPA statements and has no inline script', () => {
    for (const re of [/Testnet<\/b> only/, /do not sell/, /Illinois BIPA/, /740 ILCS 14/]) assert.match(privacy, re);
    assert.doesNotMatch(privacy, /<script/i);
    assert.doesNotMatch(terms, /<script/i);
  });
});

describe('H-2: terms.html stays non-custodial, tax-neutral, and says care vouchers are closed', () => {
  it('says care vouchers are closed / unavailable on Mainnet, with no patient data', () => {
    for (const re of [/Care vouchers are closed/, /unavailable on Mainnet<\/b>/, /no patient information/, /not insurance, not a medical service and not medical advice/]) assert.match(terms, re);
  });

  it('keeps the FIN-2019-G001 non-custodial posture as a design goal, not a legal conclusion', () => {
    for (const re of [/FIN-2019-G001/, /design goal, not a legal conclusion/, /Settlement is XRP, directly on the ledger/, /no payout partner/, /does not convert XRP to dollars or pay out any fiat/, /non-custodial/i]) assert.match(terms, re);
  });

  it('makes no tax-deductibility promise and sends donors to their own advisor re: IRC 170', () => {
    assert.match(terms, /No promise of tax deductibility/);
    assert.match(terms, /ask their own tax advisor about Internal Revenue Code § 170/);
    // the only mention is the negated "does not guarantee that any gift is tax deductible"
    assert.doesNotMatch(terms, /(?<!guarantee that any gift )\b(is|are|will be) tax[- ]deductible\b/i);
    assert.doesNotMatch(privacy, /\b(is|are|will be) tax[- ]deductible\b/i);
  });

  it('links the new privacy anchors that exist', () => {
    for (const id of ['tracking-numbers', 'clinician-data']) {
      assert.match(terms, new RegExp('href="/privacy#' + id + '"'));
      assert.match(privacy, new RegExp('id="' + id + '"'));
    }
  });
});

describe('H-3: clinician.html payouts say XRP-only, direct, non-custodial', () => {
  const payouts = /<section class="tab" id="tab-payouts"[\s\S]*?<\/section>/.exec(clinician)[0];

  it('no custodial, fiat or payout-partner phrasing remains anywhere on the page', () => {
    for (const re of [/Paid in dollars/i, /your payout partner/i, /payout partner where to send/i, /VeriChar-secured/i, /Zero crypto by default/i, /No crypto required/i,
      /Bank deposit in USD/i, /through your own licensed off-ramp provider/i, /Most clinicians never need to touch crypto/i]) assert.doesNotMatch(clinician, re, String(re));
    assert.doesNotMatch(clinician, /amountUsd/, 'settlement totals are XRP, never dollars');
  });

  it('says payment is XRP, EscrowFinish, straight to a wallet the clinician controls, with no partner, fiat path or payee account', () => {
    for (const re of [/Paid in XRP\. 0% fee\./, /<code>EscrowFinish<\/code> that pays XRP straight to the payee wallet you control/, /no payout partner, runs no dollar payout or fiat off-ramp/,
      /VeriChar holds no payee account, fiat balance or key for you/, /Settlement is always XRP, on the ledger, to your own wallet/, /Zero custody: VeriChar never holds funds, fiat or keys/]) assert.match(payouts, re);
  });

  it('keeps the stored values (bank_offramp / paypal / xrp_wallet) so the API contract is unchanged, but labels them as the clinician\'s own later step', () => {
    for (const v of ['bank_offramp', 'paypal', 'xrp_wallet']) assert.match(payouts, new RegExp('value="' + v + '"'));
    assert.match(payouts, /VeriChar does not operate, refer to or partner with it/);
    assert.match(payouts, /VeriChar is not a party to it/);
    assert.match(clinician, /const PAY_LABEL = \{ bank_offramp: 'Convert to USD myself', paypal: 'PayPal myself', xrp_wallet: 'Keep XRP' \};/);
  });

  it('the generated CSP in render.yaml carries the clinician script hash (page security is current)', () => {
    const { execFileSync } = require('node:child_process');
    const out = execFileSync(process.execPath, [path.join(ROOT, 'backend', 'scripts', 'update-page-security.js'), '--check'], { encoding: 'utf8' });
    assert.match(out, /up to date/);
  });
});
