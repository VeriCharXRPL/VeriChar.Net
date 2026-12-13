'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const portal = require('../src/charityPortal');

const NOW = Date.parse('2026-12-05T18:00:00.000Z');
const DAY = 86400 * 1000;
const charity = xrpl.Wallet.generate();
const vendor = xrpl.Wallet.generate();

function need(overrides = {}) {
  return {
    item: 'Winter coats, youth sizes',
    quantity: 40,
    unitPriceXrp: '12.5',
    currency: 'XRP',
    vendorName: 'Northside Outfitters',
    vendorAddress: vendor.classicAddress,
    description: 'Coats for the after-school program before January.',
    listingExpiresAt: new Date(NOW + 30 * DAY).toISOString(),
    cancelAfterDays: 30,
    ...overrides,
  };
}

function code(fn) {
  try {
    fn();
  } catch (error) {
    assert.ok(error instanceof portal.CharityPortalError, error.message);
    return { code: error.code, field: error.field, status: error.status };
  }
  assert.fail('expected a CharityPortalError');
  return null;
}

const ctx = { nowMs: NOW, charityAddress: charity.classicAddress };

describe('charity portal need validation', () => {
  it('normalizes a valid need to integer drops using xrpl.js xrpToDrops', () => {
    const v = portal.validateNeedInput(need(), ctx);
    assert.equal(v.unitPriceDrops, xrpl.xrpToDrops('12.5'));
    assert.equal(v.unitPriceDrops, '12500000');
    assert.equal(v.totalDrops, '500000000');
    assert.equal(v.currency, 'XRP');
    assert.equal(Object.hasOwn(v, 'vendorDestinationTag'), false);
    assert.equal(v.listingExpiresAt, new Date(NOW + 30 * DAY).toISOString());
  });

  it('defaults currency to XRP and refuses RLUSD while trust line locking is off', () => {
    const { currency, ...noCurrency } = need();
    assert.equal(currency, 'XRP');
    assert.equal(portal.validateNeedInput(noCurrency, ctx).currency, 'XRP');
    assert.deepEqual(code(() => portal.validateNeedInput(need({ currency: 'RLUSD' }), ctx)),
      { code: 'currency_unavailable', field: 'currency', status: 422 });
    assert.equal(code(() => portal.validateNeedInput(need({ currency: 'USD' }), ctx)).code, 'invalid_currency');
    assert.equal(portal.CURRENCIES.RLUSD.available, false);
    assert.match(portal.CURRENCIES.RLUSD.note, /Allow Trust Line Locking/);
  });

  it('enforces XRP amount rules: positive, at most 6 decimals, total at most 10^17 drops', () => {
    assert.equal(code(() => portal.validateNeedInput(need({ unitPriceXrp: '1.0000001' }), ctx)).code, 'invalid_amount');
    assert.equal(code(() => portal.validateNeedInput(need({ unitPriceXrp: '0' }), ctx)).code, 'invalid_amount');
    assert.equal(code(() => portal.validateNeedInput(need({ unitPriceXrp: '-1' }), ctx)).code, 'invalid_amount');
    assert.equal(code(() => portal.validateNeedInput(need({ unitPriceXrp: 5 }), ctx)).code, 'invalid_amount');
    assert.equal(code(() => portal.validateNeedInput(need({ unitPriceXrp: '1e3' }), ctx)).code, 'invalid_amount');
    assert.equal(portal.validateNeedInput(need({ unitPriceXrp: '0.000001', quantity: 1 }), ctx).totalDrops, '1');
    // 100,000,000,000 XRP (10^17 drops) is the whole supply: allowed exactly, one drop more is not.
    assert.equal(portal.validateNeedInput(need({ unitPriceXrp: '100000000000', quantity: 1 }), ctx).totalDrops,
      portal.MAX_XRP_DROPS.toString());
    assert.equal(code(() => portal.validateNeedInput(need({ unitPriceXrp: '100000000000', quantity: 2 }), ctx)).code, 'invalid_amount');
    assert.equal(code(() => portal.validateNeedInput(need({ unitPriceXrp: '100000000000.000001', quantity: 1 }), ctx)).code, 'invalid_amount');
  });

  it('M6: stores an optional real dollar invoice total in cents, strictly validated, never derived from XRP', () => {
    assert.equal(portal.validateNeedInput(need(), ctx).amountUsdCents, null, 'no dollar amount entered -> null, never invented');
    assert.equal(portal.validateNeedInput(need({ amountUsd: '' }), ctx).amountUsdCents, null);
    assert.equal(portal.validateNeedInput(need({ amountUsd: '250' }), ctx).amountUsdCents, 25000);
    assert.equal(portal.validateNeedInput(need({ amountUsd: ' 250.5 ' }), ctx).amountUsdCents, 25050);
    assert.equal(portal.validateNeedInput(need({ amountUsd: 1234.56 }), ctx).amountUsdCents, 123456);
    assert.equal(portal.validateNeedInput(need({ amountUsd: '0.01' }), ctx).amountUsdCents, 1);
    assert.equal(portal.validateNeedInput(need({ amountUsdCents: 25000 }), ctx).amountUsdCents, 25000);
    assert.equal(portal.validateNeedInput(need({ amountUsd: '100000000' }), ctx).amountUsdCents, portal.MAX_USD_CENTS);
    for (const amountUsd of ['0', '0.00', '-1', -5, '1.234', '1e3', 'abc', '$5', '1,000', NaN, Infinity, -Infinity, 0, 1e21, 0.1 + 0.2, true, {}, '100000000.01']) {
      assert.equal(code(() => portal.validateNeedInput(need({ amountUsd }), ctx)).code, 'invalid_amount_usd', String(amountUsd));
    }
    for (const amountUsdCents of [0, -1, 1.5, '25000', NaN, Infinity, portal.MAX_USD_CENTS + 1]) {
      assert.equal(code(() => portal.validateNeedInput(need({ amountUsdCents }), ctx)).code, 'invalid_amount_usd', String(amountUsdCents));
    }
    assert.equal(code(() => portal.validateNeedInput(need({ amountUsd: '250', amountUsdCents: 25000 }), ctx)).code, 'invalid_amount_usd', 'never both');
    // The XRP total is still exactly unit x quantity; the dollar amount does not touch it.
    assert.equal(portal.validateNeedInput(need({ amountUsd: '250' }), ctx).totalDrops, '500000000');
    assert.equal(portal.usdCentsToString(25000), '250.00');
    assert.equal(portal.usdCentsToString(5), '0.05');
    assert.equal(portal.usdCentsToString(null), null);
  });

  it('M6: presentNeed shows the stored dollar amount next to the XRP total, or null (never fabricated)', () => {
    const base = { ...portal.validateNeedInput(need(), ctx), id: 'n1', applicationId: 'a1', status: 'open', destinationTag: 7, createdAt: new Date(NOW).toISOString(), updatedAt: new Date(NOW).toISOString() };
    const none = portal.presentNeed(base, { nowMs: NOW });
    assert.equal(none.amountUsd, null);
    assert.equal(none.amountUsdCents, null);
    assert.equal(none.totalXrp, '500');
    const withUsd = portal.presentNeed({ ...base, amountUsdCents: 25000 }, { nowMs: NOW });
    assert.equal(withUsd.amountUsd, '250.00');
    assert.equal(withUsd.amountUsdCents, 25000);
    assert.equal(withUsd.totalXrp, '500', 'the on-chain XRP total is unchanged');
  });

  it('validates quantity as a bounded positive integer', () => {
    for (const quantity of [0, -1, 1.5, '3', portal.MAX_QUANTITY + 1]) {
      assert.equal(code(() => portal.validateNeedInput(need({ quantity }), ctx)).code, 'invalid_quantity');
    }
  });

  it('requires a classic vendor address that is not the charity or a VeriChar-controlled account', () => {
    const xAddress = xrpl.classicAddressToXAddress(vendor.classicAddress, false, true);
    assert.equal(code(() => portal.validateNeedInput(need({ vendorAddress: xAddress }), ctx)).code, 'invalid_vendor_address');
    assert.equal(code(() => portal.validateNeedInput(need({ vendorAddress: 'rNotAnAddress' }), ctx)).code, 'invalid_vendor_address');
    assert.equal(code(() => portal.validateNeedInput(need({ vendorAddress: charity.classicAddress }), ctx)).code, 'vendor_is_charity');
    const controlled = new Set([vendor.classicAddress]);
    assert.equal(code(() => portal.validateNeedInput(need(), { ...ctx, controlledAddresses: controlled })).code, 'custodial_address_rejected');
  });

  it('refuses a vendor-chosen destination tag: VeriChar assigns one per need', () => {
    for (const tag of [0, 7, 0xFFFFFFFF, '7']) {
      assert.equal(code(() => portal.validateNeedInput(need({ vendorDestinationTag: tag }), ctx)).code, 'vendor_destination_tag_retired');
    }
    // Empty values from an old form are ignored, not refused.
    for (const tag of [null, '']) assert.ok(portal.validateNeedInput(need({ vendorDestinationTag: tag }), ctx));
  });

  it('allocates destination tags in 1..4294967295', () => {
    assert.equal(portal.allocateDestinationTag(() => 1), 1);
    for (let i = 0; i < 200; i += 1) assert.ok(portal.isDestinationTag(portal.allocateDestinationTag()));
    for (const bad of [0, -1, 0x100000000, 1.5, '9']) assert.equal(portal.isDestinationTag(bad), false);
  });

  it('shows the need tag in the public view and in the escrow terms', () => {
    const record = { id: 'n1', applicationId: 'a1', status: 'open', item: 'Cots', quantity: 1, unitPriceDrops: '1000000', totalDrops: '1000000',
      currency: 'XRP', vendorName: 'Sample Vendor', vendorAddress: 'rH1K1fcekQYN6ncdcayNY2WjHfGsB7f7ee', destinationTag: 3141592653,
      destinationTagSource: 'assigned', description: 'd', listingExpiresAt: new Date(Date.now() + 86400000).toISOString(), cancelAfterDays: 7 };
    const view = portal.presentNeed(record);
    assert.equal(view.destinationTag, 3141592653);
    assert.equal(view.escrowTerms.destinationTag, 3141592653);
    assert.equal(view.escrowTerms.destinationTagRequired, true);
  });

  it('bounds the escrow CancelAfter window and the listing expiry', () => {
    for (const cancelAfterDays of [0, 366, 2.5, '30']) {
      assert.equal(code(() => portal.validateNeedInput(need({ cancelAfterDays }), ctx)).code, 'invalid_cancel_after_days');
    }
    for (const listingExpiresAt of [new Date(NOW - DAY).toISOString(), new Date(NOW + 30 * 60 * 1000).toISOString(),
      new Date(NOW + 366 * DAY).toISOString(), 'soon', 12]) {
      assert.equal(code(() => portal.validateNeedInput(need({ listingExpiresAt }), ctx)).code, 'invalid_listing_expires_at');
    }
    assert.equal(portal.validateNeedInput(need({ cancelAfterDays: 365, listingExpiresAt: new Date(NOW + 365 * DAY).toISOString() }), ctx).cancelAfterDays, 365);
  });

  it('requires plain-text item, vendor name, and description and refuses unknown fields', () => {
    assert.deepEqual(code(() => portal.validateNeedInput(need({ item: '  ' }), ctx)), { code: 'invalid_field', field: 'item', status: 400 });
    assert.equal(code(() => portal.validateNeedInput(need({ description: 'x'.repeat(1001) }), ctx)).field, 'description');
    assert.equal(code(() => portal.validateNeedInput(need({ vendorName: 'bad\u0007name' }), ctx)).field, 'vendorName');
    assert.deepEqual(code(() => portal.validateNeedInput(need({ amountDrops: '1' }), ctx)), { code: 'unknown_field', field: 'amountDrops', status: 400 });
    assert.equal(code(() => portal.validateNeedInput([], ctx)).code, 'invalid_body');
  });
});

describe('charity portal escrow terms use Ripple-epoch seconds', () => {
  it('computes CancelAfter as Ripple time now plus the window, per xrpl.org', () => {
    const v = portal.validateNeedInput(need({ cancelAfterDays: 14 }), ctx);
    const terms = portal.escrowTermsForNeed(v, NOW);
    const expected = Math.floor(NOW / 1000) - 946684800 + 14 * 86400;
    assert.equal(terms.cancelAfterIfSignedNow, expected);
    assert.equal(terms.cancelAfterIfSignedNow, xrpl.unixTimeToRippleTime(NOW) + 14 * 86400);
    assert.equal(terms.cancelAfterIfSignedNowIso, new Date(NOW + 14 * DAY).toISOString());
    assert.equal(terms.rippleEpochUnix, 946684800);
    assert.equal(terms.destination, vendor.classicAddress);
    assert.equal(terms.amountDrops, v.totalDrops);
  });

  it('presents open, expired, and withdrawn needs with XRP strings from drops', () => {
    const v = portal.validateNeedInput(need({ unitPriceXrp: '0.25', quantity: 3 }), ctx);
    const record = { ...v, id: 'n1', applicationId: 'a1', status: 'open', createdAt: 'c', updatedAt: 'u' };
    const open = portal.presentNeed(record, { nowMs: NOW });
    assert.equal(open.status, 'open');
    assert.equal(open.unitPriceXrp, '0.25');
    assert.equal(open.totalXrp, '0.75');
    assert.equal(open.network, 'testnet');
    assert.ok(open.escrowTerms);
    const expired = portal.presentNeed(record, { nowMs: NOW + 31 * DAY });
    assert.equal(expired.status, 'expired');
    assert.equal(expired.escrowTerms, undefined);
    assert.equal(portal.presentNeed({ ...record, status: 'withdrawn' }, { nowMs: NOW }).status, 'withdrawn');
    assert.equal(portal.dropsToXrpString('1000000'), '1');
    assert.equal(portal.dropsToXrpString('1'), '0.000001');
  });
});

describe('charity portal wallet links and sessions', () => {
  const keyA = portal.deriveWalletLinkKey(Buffer.alloc(32, 1));
  const keyB = portal.deriveWalletLinkKey(Buffer.alloc(32, 2));

  it('derives a deterministic HMAC link bound to key, EIN, and classic address', () => {
    const h = portal.walletLinkHash(keyA, '12-3456789', charity.classicAddress);
    assert.match(h, /^[0-9a-f]{64}$/);
    assert.equal(h, portal.walletLinkHash(keyA, '123456789', charity.classicAddress));
    assert.notEqual(h, portal.walletLinkHash(keyB, '123456789', charity.classicAddress));
    assert.notEqual(h, portal.walletLinkHash(keyA, '123456788', charity.classicAddress));
    assert.notEqual(h, portal.walletLinkHash(keyA, '123456789', vendor.classicAddress));
    const x = xrpl.classicAddressToXAddress(charity.classicAddress, false, true);
    assert.equal(portal.walletLinkHash(keyA, '123456789', x), h, 'X-address links to its classic account');
    assert.equal(portal.walletLinkHash(keyA, 'bad', charity.classicAddress), null);
    assert.equal(portal.walletLinkHash(keyA, '123456789', 'nope'), null);
    assert.notEqual(portal.unlinkableMarker(keyA, 'id-1'), h);
    assert.throws(() => portal.deriveWalletLinkKey(Buffer.alloc(16)));
  });

  it('links only charity applications that carry an EIN and an account', () => {
    const data = { taxId: '123456789', xrplAccount: charity.classicAddress };
    assert.equal(portal.walletLinkHashForApplication(keyA, 'charity', data), portal.walletLinkHash(keyA, '123456789', charity.classicAddress));
    assert.equal(portal.walletLinkHashForApplication(keyA, 'vendor', data), null);
    assert.equal(portal.walletLinkHashForApplication(keyA, 'charity', { taxId: '123456789', xrplAccount: null }), null);
  });

  it('issues prefixed random session tokens and reads only well-formed bearer tokens', () => {
    const token = portal.createSessionToken();
    assert.match(token, /^vcs_[0-9a-f]{64}$/);
    assert.notEqual(token, portal.createSessionToken());
    assert.match(portal.hashSessionToken(token), /^[0-9a-f]{64}$/);
    assert.equal(portal.readSessionToken({ headers: { authorization: `Bearer ${token}` } }), token);
    assert.equal(portal.readSessionToken({ headers: { authorization: `Bearer ${token}x` } }), null);
    assert.equal(portal.readSessionToken({ headers: { authorization: 'Bearer reviewer-token-0123456789abcdef0123' } }), null);
    assert.equal(portal.readSessionToken({ headers: {} }), null);
  });

  it('chooses the verified application first, then the newest', () => {
    const apps = [
      { id: 'old', kind: 'charity', status: 'submitted', created_at: '2026-01-01T00:00:00Z' },
      { id: 'new', kind: 'charity', status: 'submitted', created_at: '2026-02-01T00:00:00Z' },
      { id: 'ok', kind: 'charity', status: 'verified', created_at: '2025-01-01T00:00:00Z' },
      { id: 'v', kind: 'vendor', status: 'verified', created_at: '2027-01-01T00:00:00Z' },
    ];
    assert.equal(portal.chooseLinkedApplication(apps).id, 'ok');
    assert.equal(portal.chooseLinkedApplication(apps.slice(0, 2)).id, 'new');
    assert.equal(portal.chooseLinkedApplication([apps[3]]), null);
    assert.equal(portal.chooseLinkedApplication([]), null);
  });

  it('masks the EIN to its last four digits and only accepts verichar.net proofs', () => {
    assert.equal(portal.maskEin('123456789'), 'XX-XXX6789');
    assert.equal(portal.maskEin('bad'), null);
    assert.deepEqual([...portal.PORTAL_PROOF_DOMAINS], ['verichar.net', 'www.verichar.net']);
  });
});
