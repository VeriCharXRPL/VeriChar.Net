'use strict';

/**
 * Freight / LTL and retail fulfillment carriers, and self-serve partner onboarding tracks
 * (migration 032_freight_retail_onboarding.sql).
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const shipping = require('../src/shippingTracking');
const profile = require('../src/vendorProfile');
const { createMemoryVendorStore } = require('../src/vendorStore');
const { createVendorPortalRoutes } = require('../src/vendorPortalApi');

const NOW = Date.parse('2026-12-20T12:00:00.000Z');
const KEY = Buffer.alloc(32, 7).toString('hex');
const VENDOR = 'rVendorFreight1111111111111111';
const E1 = '0f0f0f0f-0000-4000-8000-000000000001';
const E2 = '0f0f0f0f-0000-4000-8000-000000000002';

const code = (fn) => { try { fn(); return 'ok'; } catch (e) { return e.code; } };

describe('shippingTracking: freight / LTL and retail fulfillment carriers', () => {
  it('keeps ups, usps, and fedex exactly as before', () => {
    assert.deepEqual(shipping.CARRIERS.slice(0, 3), ['ups', 'usps', 'fedex']);
    assert.deepEqual(shipping.validateTracking('UPS', '1z 999 aa1 01 2345 6784'), { carrier: 'ups', trackingNumber: '1Z999AA10123456784' });
    assert.equal(shipping.validateTracking('usps', 'EC123456789US').trackingNumber, 'EC123456789US');
    assert.equal(shipping.validateTracking('fedex', '1234 5678 9012').trackingNumber, '123456789012');
  });

  it('accepts each new carrier format, normalized', () => {
    assert.equal(shipping.validateTracking('fedex_freight', '123-456-789').trackingNumber, '123456789');
    assert.equal(shipping.validateTracking('FedEx_Freight', '123456789012').trackingNumber, '123456789012');
    assert.equal(shipping.validateTracking('ups_freight', '123456789').trackingNumber, '123456789');
    assert.equal(shipping.validateTracking('ups_freight', '1234567890').trackingNumber, '1234567890');
    assert.equal(shipping.validateTracking('dhl', '1234567890').trackingNumber, '1234567890');
    assert.equal(shipping.validateTracking('dhl', 'jd014600003456789012').trackingNumber, 'JD014600003456789012');
    assert.equal(shipping.validateTracking('dhl', 'GM1234567890123456').trackingNumber, 'GM1234567890123456');
    assert.equal(shipping.validateTracking('dhl', 'LX123456789DE').trackingNumber, 'LX123456789DE');
    assert.equal(shipping.validateTracking('amazon_logistics', 'tba123456789012').trackingNumber, 'TBA123456789012');
    assert.equal(shipping.validateTracking('amazon_logistics', 'TBA 123456789012345').trackingNumber, 'TBA123456789012345');
    assert.equal(shipping.validateTracking('ltl_freight', 'ab-1234').trackingNumber, 'AB1234');
    assert.equal(shipping.validateTracking('ltl_freight', '12345678901234567890').trackingNumber, '12345678901234567890');
  });

  it('refuses wrong formats for the new carriers', () => {
    assert.equal(code(() => shipping.validateTracking('fedex_freight', '12345678')), 'invalid_tracking_number');
    assert.equal(code(() => shipping.validateTracking('fedex_freight', '1234567890123')), 'invalid_tracking_number');
    assert.equal(code(() => shipping.validateTracking('ups_freight', '12345678')), 'invalid_tracking_number');
    assert.equal(code(() => shipping.validateTracking('ups_freight', '12345678901')), 'invalid_tracking_number');
    assert.equal(code(() => shipping.validateTracking('dhl', '123456789')), 'invalid_tracking_number');
    assert.equal(code(() => shipping.validateTracking('dhl', 'XX1234567890')), 'invalid_tracking_number');
    assert.equal(code(() => shipping.validateTracking('amazon_logistics', 'TBA12345678901')), 'invalid_tracking_number');
    assert.equal(code(() => shipping.validateTracking('amazon_logistics', '123456789012')), 'invalid_tracking_number');
    assert.equal(code(() => shipping.validateTracking('ltl_freight', '12345')), 'invalid_tracking_number');
    assert.equal(code(() => shipping.validateTracking('ltl_freight', 'ABCDEF')), 'invalid_tracking_number', 'needs at least one digit');
    assert.equal(code(() => shipping.validateTracking('ltl_freight', 'AB/1234')), 'invalid_tracking_number', 'punctuation other than spaces and hyphens');
    assert.equal(code(() => shipping.validateTracking('ltl_freight', 'A'.repeat(19) + '1B')), 'invalid_tracking_number');
    assert.equal(code(() => shipping.validateTracking('ontrac', '1234567890')), 'invalid_carrier');
  });

  it('seals and opens short freight numbers with the gift + carrier AAD, and blind indexes round-trip', () => {
    const keys = shipping.deriveTrackingKeys(KEY);
    for (const [carrier, number] of [['ltl_freight', 'AB1234'], ['fedex_freight', '123456789'], ['dhl', '1234567890'], ['amazon_logistics', 'TBA123456789012']]) {
      const sealed = shipping.sealTrackingNumber(keys, { escrowId: E1, carrier, trackingNumber: number });
      assert.equal(sealed.ciphertext.length, number.length + 12, "plaintext plus the 12-byte key id header");
      assert.match(sealed.blindIndex, /^[0-9a-f]{64}$/);
      assert.equal(sealed.last4, number.slice(-4));
      assert.equal(shipping.openTrackingNumber(keys, { escrowId: E1, carrier, ...sealed }), number);
      assert.throws(() => shipping.openTrackingNumber(keys, { ...sealed, escrowId: E2, carrier }), 'another gift fails the AAD');
      assert.throws(() => shipping.openTrackingNumber(keys, { ...sealed, escrowId: E1, carrier: 'ups' }), 'another carrier fails the AAD');
      assert.equal(shipping.trackingBlindIndex(keys, carrier, number.toLowerCase()), sealed.blindIndex);
      if (carrier !== 'ltl_freight') assert.notEqual(shipping.trackingBlindIndex(keys, 'ltl_freight', number), sealed.blindIndex, 'carrier-scoped');
    }
  });

  it('presents new carriers with labels, and generic LTL has no single public tracking page', () => {
    const v = shipping.presentShipmentForVendor({ carrier: 'ltl_freight', trackingNumber: 'AB1234', status: 'pending', events: [] });
    assert.equal(v.carrierLabel, 'LTL Freight (PRO / BOL)');
    assert.equal(v.trackingUrl, null);
    const a = shipping.presentShipmentForVendor({ carrier: 'amazon_logistics', trackingNumber: 'TBA123456789012', status: 'pending', events: [] });
    assert.match(a.trackingUrl, /^https:\/\/track\.amazon\.com\/tracking\/TBA123456789012$/);
    const s = shipping.presentShipmentSummary({ carrier: 'fedex_freight', trackingNumber: '1234567890', trackingLast4: '7890', status: 'in_transit' });
    assert.equal(s.carrierLabel, 'FedEx Freight');
    assert.ok(!JSON.stringify(s).includes('1234567890'));
  });

  it('validates optional non-PII freight details and keeps only the Bill of Lading last four', () => {
    assert.deepEqual(shipping.normalizeFreightDetails('ltl_freight', { billOfLading: 'bol 9988-77', liftgateRequired: true, palletCount: '3' }),
      { billOfLadingLast4: '8877', liftgateRequired: true, palletCount: 3 });
    assert.deepEqual(shipping.normalizeFreightDetails('ups', undefined), { billOfLadingLast4: null, liftgateRequired: null, palletCount: null });
    assert.equal(code(() => shipping.normalizeFreightDetails('ups', { palletCount: 2 })), 'freight_details_not_allowed');
    assert.equal(code(() => shipping.normalizeFreightDetails('ltl_freight', { palletCount: 0 })), 'invalid_pallet_count');
    assert.equal(code(() => shipping.normalizeFreightDetails('ltl_freight', { palletCount: 100 })), 'invalid_pallet_count');
    assert.equal(code(() => shipping.normalizeFreightDetails('ltl_freight', { liftgateRequired: 'yes' })), 'invalid_liftgate_required');
    assert.equal(code(() => shipping.normalizeFreightDetails('ltl_freight', { billOfLading: 'ABCDE' })), 'invalid_bill_of_lading');
    assert.equal(code(() => shipping.normalizeFreightDetails('ltl_freight', { signature: 'Jane' })), 'unknown_field');
  });

  it('webhook HMAC covers the timestamp and body for freight carriers too', () => {
    const secret = 's'.repeat(40);
    const ts = String(Math.floor(NOW / 1000));
    const body = { carrier: 'ltl_freight', trackingNumber: 'AB1234', status: 'in_transit' };
    const sig = shipping.webhookSignature(secret, ts, body);
    assert.equal(shipping.verifyWebhookSignature(secret, body, sig, ts), true);
    assert.equal(shipping.verifyWebhookSignature(secret, { ...body, status: 'delivered' }, sig, ts), false);
    assert.equal(shipping.verifyWebhookSignature(secret, body, sig, String(Number(ts) + 1)), false);
  });
});

describe('vendorStore (memory): freight shipments', () => {
  it('stores freight details, finds freight shipments by blind index, and a delivered scan only queues a notice', async () => {
    const store = createMemoryVendorStore({ now: () => NOW, applicationDataKey: KEY });
    const attached = await store.attachShipment({
      escrowId: E1, needId: 'n1', vendorAddress: VENDOR, carrier: 'ltl_freight', trackingNumber: 'AB1234',
      freight: { billOfLadingLast4: '8877', liftgateRequired: true, palletCount: 3 },
    });
    assert.equal(attached.shipment.trackingNumber, 'AB1234');
    assert.deepEqual([attached.shipment.billOfLadingLast4, attached.shipment.liftgateRequired, attached.shipment.palletCount], ['8877', true, 3]);
    assert.equal((await store.findShipmentsByTracking('ltl_freight', 'ab-1234'))[0].escrowId, E1);
    assert.deepEqual(await store.attachShipment({ escrowId: E2, needId: 'n2', vendorAddress: 'rOther', carrier: 'ltl_freight', trackingNumber: 'AB1234' }), { conflict: 'tracking_number_in_use' });
    const at = new Date(NOW - 60_000).toISOString();
    const one = await store.recordCarrierUpdate(E1, { status: 'delivered', deliveredAt: at, events: [], source: 'carrier_webhook' });
    const two = await store.recordCarrierUpdate(E1, { status: 'delivered', deliveredAt: at, events: [], source: 'carrier_webhook' });
    assert.deepEqual([one.queuedNow, two.queuedNow], [true, false]);
    const notes = await store.listNotificationsForNeeds(['n1']);
    assert.equal(notes.length, 1);
    assert.equal(notes[0].carrier, 'ltl_freight');
  });

  it('memory profiles default to a local vendor and keep partner fields', async () => {
    const store = createMemoryVendorStore({ applicationDataKey: KEY });
    const saved = await store.saveProfile(VENDOR, profile.applyProfileUpdate(null, { partnerType: 'freight_carrier', coverageScope: 'nationwide', usdotNumber: '1234567' }));
    assert.equal(saved.partnerType, 'freight_carrier');
    assert.equal((await store.getProfile(VENDOR)).usdotNumber, '1234567');
  });
});

describe('vendorProfile: partner onboarding tracks', () => {
  const err = (current, body, opts) => { try { profile.applyProfileUpdate(current, body, opts); return null; } catch (e) { return [e.code, e.field]; } };

  it('defaults every existing vendor to local_vendor / local', () => {
    const d = profile.defaultProfile();
    assert.equal(d.partnerType, 'local_vendor');
    assert.equal(d.coverageScope, 'local');
    const p = profile.presentProfile('rX', null);
    assert.equal(p.partnerType, 'local_vendor');
    assert.equal(p.resolvedDefaultShippingTier, 'domestic_express');
    const legacy = profile.applyProfileUpdate({ catalog: [], serviceRadiusMiles: 10, websiteUrl: null, preferredPayoutMethod: 'paypal' }, { serviceRadiusMiles: 20 });
    assert.equal(legacy.partnerType, 'local_vendor');
    assert.equal(legacy.preferredPayoutMethod, 'paypal');
  });

  it('freight carrier: nationwide coverage, USDOT / MC validation, freight_pallet default tier', () => {
    const f = profile.applyProfileUpdate(null, { partnerType: 'freight_carrier', coverageScope: 'nationwide', usdotNumber: 'USDOT 1234567', mcNumber: 'MC-123456', supportedCarriers: ['LTL_FREIGHT', 'fedex_freight'], fulfillmentMode: 'freight_ltl' });
    assert.deepEqual([f.partnerType, f.coverageScope, f.usdotNumber, f.mcNumber, f.supportedCarriers, f.fulfillmentMode], ['freight_carrier', 'nationwide', '1234567', '123456', ['ltl_freight', 'fedex_freight'], 'freight_ltl']);
    const view = profile.presentProfile('rX', f);
    assert.equal(view.resolvedDefaultShippingTier, 'freight_pallet');
    assert.equal(view.partnerTypeLabel, 'Freight / Carrier');
    assert.equal(profile.applyProfileUpdate(f, { defaultShippingTier: 'crew_dispatch' }).defaultShippingTier, 'crew_dispatch');
    assert.equal(profile.resolvedDefaultShippingTier(profile.applyProfileUpdate(f, { defaultShippingTier: 'crew_dispatch' })), 'crew_dispatch');
    assert.deepEqual(err(null, { partnerType: 'freight_carrier', usdotNumber: '123456789' }), ['invalid_usdot_number', 'usdotNumber']);
    assert.deepEqual(err(null, { partnerType: 'freight_carrier', usdotNumber: '12A' }), ['invalid_usdot_number', 'usdotNumber']);
    assert.deepEqual(err(null, { partnerType: 'freight_carrier', mcNumber: 'MC-1234' }), ['invalid_mc_number', 'mcNumber']);
    assert.deepEqual(err(null, { partnerType: 'freight_carrier', mcNumber: '12345678' }), ['invalid_mc_number', 'mcNumber']);
    assert.deepEqual(err(null, { partnerType: 'national_retail', mcNumber: '123456' }), ['freight_fields_only_for_freight_carrier', 'mcNumber']);
    assert.deepEqual(err(null, { partnerType: 'freight_carrier', supportedCarriers: ['pigeon'] }), ['invalid_supported_carriers', 'supportedCarriers']);
    assert.deepEqual(err(null, { partnerType: 'freight_carrier', fulfillmentMode: 'drone' }), ['invalid_fulfillment_mode', 'fulfillmentMode']);
    assert.deepEqual(err(null, { partnerType: 'warehouse' }), ['invalid_partner_type', 'partnerType']);
    assert.deepEqual(err(null, { coverageScope: 'global' }), ['invalid_coverage_scope', 'coverageScope']);
    assert.deepEqual(err(null, { partnerType: 'national_retail', defaultShippingTier: 'overnight' }), ['invalid_shipping_tier', 'defaultShippingTier']);
  });

  it('national retail defaults to domestic_express; PUT without partner fields keeps the stored track; switching away clears USDOT / MC', () => {
    const n = profile.applyProfileUpdate(null, { partnerType: 'national_retail', coverageScope: 'nationwide', fulfillmentMode: 'retail_order_link' });
    assert.equal(profile.resolvedDefaultShippingTier(n), 'domestic_express');
    const put = profile.applyProfileUpdate(n, { catalog: [], preferredPayoutMethod: 'paypal' }, { partial: false });
    assert.equal(put.partnerType, 'national_retail');
    assert.equal(put.coverageScope, 'nationwide');
    const f = profile.applyProfileUpdate(null, { partnerType: 'freight_carrier', usdotNumber: '7654321', mcNumber: '654321' });
    const switched = profile.applyProfileUpdate(f, { partnerType: 'local_vendor' });
    assert.deepEqual([switched.partnerType, switched.usdotNumber, switched.mcNumber], ['local_vendor', null, null]);
  });
});

function harness({ screeningGate = null, screeningRequired = false, names = [], vendorStore } = {}) {
  const sent = [];
  const store = vendorStore || createMemoryVendorStore({ now: () => NOW, applicationDataKey: KEY });
  store.vendorNamesByAddress.set(VENDOR, names);
  const bodies = [];
  const handle = createVendorPortalRoutes({
    sendJson: (res, status, body) => sent.push({ status, body }),
    readBody: async () => bodies.shift(),
    deliveryStore: {
      listEscrowsByDestination: async () => [{ id: E1, destination: VENDOR, status: 'funded', needId: 'n1' }],
      getEscrow: async (id) => (id === E1 ? { id: E1, destination: VENDOR, status: 'funded', needId: 'n1', cancelAfter: Math.floor(NOW / 1000) + 30 * 86400 } : null),
      expireProofs: async () => {},
      listProofsForEscrows: async () => [],
      listEvents: async () => [],
      listEventsForNeeds: async () => [],
    },
    vendorStore: store,
    portalStore: {},
    charityAuth: {},
    requireRoleSession: async () => ({ account: { address: VENDOR } }),
    carrierWebhookSecret: 'w'.repeat(48),
    screeningGate,
    screeningRequired,
    lookupVendorNames: (a) => store.listVendorNamesForAddress(a),
    now: () => NOW,
  });
  const res = { setHeader() {} };
  const call = async (method, url, body, headers = {}) => {
    bodies.push(body);
    sent.length = 0;
    await handle({ method, headers, resume() {} }, res, new URL('http://x' + url));
    return sent[0];
  };
  return { call, store };
}

describe('vendor portal API: freight attach and partner onboarding', () => {
  it('attaches freight / LTL tracking with freight details, and refuses freight details on parcel carriers', async () => {
    const h = harness();
    const ok = await h.call('POST', '/v1/vendor/shipments/' + E1, { carrier: 'ltl_freight', trackingNumber: 'PRO 4455 66', freight: { billOfLading: 'BOL998877', liftgateRequired: false, palletCount: 2 } });
    assert.equal(ok.status, 201, JSON.stringify(ok.body));
    assert.equal(ok.body.shipment.carrier, 'ltl_freight');
    assert.deepEqual(ok.body.shipment.freight, { billOfLadingLast4: '8877', liftgateRequired: false, palletCount: 2 });
    assert.ok(!JSON.stringify(ok.body).includes('BOL998877'), 'full BOL is never stored or returned');
    const bad = await h.call('POST', '/v1/vendor/shipments/' + E1, { carrier: 'ups', trackingNumber: '1Z999AA10123456784', freight: { palletCount: 1 } });
    assert.deepEqual([bad.status, bad.body.error], [400, 'freight_details_not_allowed']);
    const unknown = await h.call('POST', '/v1/vendor/shipments/' + E1, { carrier: 'ltl_freight', trackingNumber: 'AB1234', freight: { signedBy: 'x' } });
    assert.deepEqual([unknown.status, unknown.body.error, unknown.body.field], [400, 'unknown_field', 'signedBy']);
    const list = await h.call('GET', '/v1/vendor/shipments');
    assert.deepEqual(list.body.carriers.map((c) => c.code), shipping.CARRIERS);
  });

  it('carrier webhook: HMAC + replay protection for a freight carrier; delivered queues the charity notice and never releases', async () => {
    const h = harness();
    await h.call('POST', '/v1/vendor/shipments/' + E1, { carrier: 'fedex_freight', trackingNumber: '1234567890' });
    const secret = 'w'.repeat(48);
    const ts = String(Math.floor(NOW / 1000));
    const body = { carrier: 'fedex_freight', trackingNumber: '1234567890', status: 'delivered', deliveredAt: new Date(NOW - 60_000).toISOString() };
    const sig = shipping.webhookSignature(secret, ts, body);
    const forged = await h.call('POST', '/v1/shipping/carrier-events', body, { 'x-verichar-timestamp': ts, 'x-verichar-carrier-signature': sig.replace(/.$/, (c) => (c === '0' ? '1' : '0')) });
    assert.deepEqual([forged.status, forged.body.error], [401, 'invalid_signature']);
    const first = await h.call('POST', '/v1/shipping/carrier-events', body, { 'x-verichar-timestamp': ts, 'x-verichar-carrier-signature': sig });
    assert.equal(first.status, 200, JSON.stringify(first.body));
    assert.equal(first.body.notificationsQueued, 1);
    assert.equal(first.body.matched, 1);
    assert.equal((await h.store.getShipment(E1)).status, 'delivered');
    const replay = await h.call('POST', '/v1/shipping/carrier-events', body, { 'x-verichar-timestamp': ts, 'x-verichar-carrier-signature': sig });
    assert.deepEqual([replay.status, replay.body.error], [409, 'webhook_replay']);
    assert.equal((await h.store.listNotificationsForNeeds(['n1'])).length, 1);
  });

  it('partner onboarding runs the live screening gate and fails closed on a hit, stale lists, or no gate where screening is required', async () => {
    const calls = [];
    const gate = (result) => ({ check: async (input) => { calls.push(input); return result; } });
    const okGate = harness({ screeningGate: gate({ ok: true }), screeningRequired: true });
    const saved = await okGate.call('PUT', '/v1/vendor/profile', { partnerType: 'freight_carrier', coverageScope: 'nationwide', businessName: 'Example Freight LLC', usdotNumber: '1234567' });
    assert.equal(saved.status, 200, JSON.stringify(saved.body));
    assert.equal(saved.body.profile.partnerType, 'freight_carrier');
    assert.equal(saved.body.profile.resolvedDefaultShippingTier, 'freight_pallet');
    assert.deepEqual(calls.at(-1), { vendorAddress: VENDOR, vendorName: 'Example Freight LLC' });

    const hit = harness({ screeningGate: gate({ ok: false, status: 403, error: 'vendor_screening_hit', list: 'sam_exclusions' }), screeningRequired: true });
    const refused = await hit.call('PATCH', '/v1/vendor/profile', { partnerType: 'national_retail', businessName: 'Example Retail' });
    assert.deepEqual([refused.status, refused.body.error], [403, 'vendor_screening_hit']);
    assert.equal(await hit.store.getProfile(VENDOR), null, 'nothing saved on a hit');

    const stale = harness({ screeningGate: gate({ ok: false, status: 503, error: 'screening_stale', datasets: ['ofac_sdn'] }), screeningRequired: true });
    assert.equal((await stale.call('PUT', '/v1/vendor/profile', { partnerType: 'national_retail', businessName: 'Example Retail' })).body.error, 'screening_stale');

    const noGate = harness({ screeningGate: null, screeningRequired: true });
    assert.deepEqual([(await noGate.call('PUT', '/v1/vendor/profile', { catalog: [] })).status, (await noGate.call('PUT', '/v1/vendor/profile', { catalog: [] })).body.error], [503, 'screening_unavailable']);

    const noName = harness({ screeningGate: gate({ ok: true }), screeningRequired: true });
    const missing = await noName.call('PUT', '/v1/vendor/profile', { partnerType: 'freight_carrier' });
    assert.deepEqual([missing.status, missing.body.error, missing.body.reason], [503, 'screening_unavailable', 'business_name_required']);

    const listed = harness({ screeningGate: gate({ ok: true }), screeningRequired: true, names: ['Listed Vendor Name'] });
    const viaNeed = await listed.call('PUT', '/v1/vendor/profile', { partnerType: 'national_retail', coverageScope: 'nationwide' });
    assert.equal(viaNeed.status, 200, JSON.stringify(viaNeed.body));
    assert.equal(calls.at(-1).vendorName, 'Listed Vendor Name');

    const local = harness({ screeningGate: gate({ ok: true }), screeningRequired: true });
    const localSave = await local.call('PUT', '/v1/vendor/profile', { catalog: [], partnerType: 'local_vendor', coverageScope: 'local' });
    assert.equal(localSave.status, 200, 'a local vendor with no known name keeps saving as before');
    assert.equal(localSave.body.profile.partnerType, 'local_vendor');
  });

  it('rejects invalid partner fields with 400 before screening', async () => {
    const h = harness({ screeningGate: { check: async () => ({ ok: true }) }, screeningRequired: true });
    const r = await h.call('PUT', '/v1/vendor/profile', { partnerType: 'freight_carrier', usdotNumber: '123456789', businessName: 'X' });
    assert.deepEqual([r.status, r.body.error, r.body.field], [400, 'invalid_usdot_number', 'usdotNumber']);
  });
});

describe('migration 032 file', () => {
  const sql = fs.readFileSync(path.join(__dirname, '..', 'migrations', '032_freight_retail_onboarding.sql'), 'utf8');
  it('is numbered after 031, leaves 025 reserved, and is idempotent in form', () => {
    const files = fs.readdirSync(path.join(__dirname, '..', 'migrations')).filter((f) => f.endsWith('.sql')).sort();
    assert.ok(files.includes('032_freight_retail_onboarding.sql'));
    assert.equal(files[files.length - 1], '047_xaman_release_key_and_refund_requests.sql');
    assert.ok(!files.some((f) => f.startsWith('025_')));
    assert.match(sql, /ADD COLUMN IF NOT EXISTS partner_type/);
    assert.match(sql, /ltl_freight/);
    assert.match(sql, /pg_constraint/);
    assert.doesNotMatch(sql, /\bDROP TABLE\b/);
  });
});

describe('vendor.html: freight carriers and partner type', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', '..', 'web', 'vendor.html'), 'utf8');
  it('offers the new carriers and the partner type selector', () => {
    for (const c of ['fedex_freight', 'ups_freight', 'dhl', 'amazon_logistics', 'ltl_freight']) assert.ok(html.includes('<option value="' + c + '">'), c);
    assert.ok(html.includes('id="profPartnerType"'));
    assert.ok(html.includes('id="profUsdotWrap" hidden'));
    assert.ok(html.includes('id="profMcWrap" hidden'));
    assert.doesNotMatch(html, /simulated|prototype/i);
  });
});

describe('vendor portal API: QA fixes for profile screening', () => {
  const hit = { ok: false, status: 403, error: 'vendor_screening_hit', list: 'sam_exclusions' };
  const walletHit = { ok: false, status: 403, error: 'vendor_screening_hit' };

  it('screens every charity-listed name, including the 11th and later, and rejects a hit there', async () => {
    const calls = [];
    const names = Array.from({ length: 14 }, (_, i) => 'Listed Vendor ' + String(i + 1).padStart(2, '0'));
    const gate = { check: async (input) => { calls.push(input); return input.vendorName === names[10] ? hit : { ok: true }; } };
    const h = harness({ screeningGate: gate, screeningRequired: true, names });
    const r = await h.call('PUT', '/v1/vendor/profile', { catalog: [], partnerType: 'local_vendor' });
    assert.deepEqual([r.status, r.body.error], [403, 'vendor_screening_hit'], JSON.stringify(r.body));
    assert.equal(await h.store.getProfile(VENDOR), null, 'nothing saved when the 11th name is a hit');
    assert.ok(calls.some((c) => c.vendorName === names[10]), 'the 11th listed name is screened');
    // With no hit anywhere, every one of the 14 names is screened (none skipped past 10).
    const allCalls = [];
    const clean = harness({ screeningGate: { check: async (input) => { allCalls.push(input.vendorName); return { ok: true }; } }, screeningRequired: true, names });
    assert.equal((await clean.call('PUT', '/v1/vendor/profile', { catalog: [], partnerType: 'local_vendor' })).status, 200);
    assert.deepEqual([...allCalls].sort(), [...names].sort(), 'every listed name is screened');
  });

  it('deduplicates normalized names and refuses (never skips) past the safety cap', async () => {
    const calls = [];
    const gate = { check: async (input) => { calls.push(input); return { ok: true }; } };
    const dup = harness({ screeningGate: gate, screeningRequired: true, names: ['Acme Supply LLC', 'LLC, acme supply', 'ACME SUPPLY LLC'] });
    assert.equal((await dup.call('PUT', '/v1/vendor/profile', { businessName: 'Acme Supply LLC' })).status, 200);
    assert.equal(calls.length, 1, 'normalized duplicates are screened once');

    const many = Array.from({ length: 201 }, (_, i) => 'Distinct Vendor Number ' + i);
    const capped = harness({ screeningGate: gate, screeningRequired: true, names: many });
    const r = await capped.call('PUT', '/v1/vendor/profile', { partnerType: 'national_retail', businessName: 'Big Retail' });
    assert.deepEqual([r.status, r.body.error, r.body.reason], [503, 'screening_unavailable', 'too_many_screening_names']);
    assert.equal(await capped.store.getProfile(VENDOR), null);
  });

  it('a local vendor save with no name still runs the wallet OFAC check and blocks a sanctioned wallet', async () => {
    const calls = [];
    const gate = { check: async (input) => { calls.push(input); return input.vendorAddress === VENDOR ? walletHit : { ok: true }; } };
    const h = harness({ screeningGate: gate, screeningRequired: true });
    const r = await h.call('PUT', '/v1/vendor/profile', { catalog: [], partnerType: 'local_vendor', coverageScope: 'local' });
    assert.deepEqual([r.status, r.body.error], [403, 'vendor_screening_hit'], JSON.stringify(r.body));
    assert.equal(await h.store.getProfile(VENDOR), null, 'sanctioned wallet is not saved');
    assert.deepEqual(calls, [{ vendorAddress: VENDOR, addressOnly: true }]);

    const cleanCalls = [];
    const clean = harness({ screeningGate: { check: async (input) => { cleanCalls.push(input); return { ok: true }; } }, screeningRequired: true });
    const ok = await clean.call('PATCH', '/v1/vendor/profile', { catalog: [] });
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    assert.deepEqual(cleanCalls, [{ vendorAddress: VENDOR, addressOnly: true }]);
  });

  for (const track of ['freight_carrier', 'national_retail']) {
    it(track + ' cannot PATCH to local_vendor while clearing business_name to slip past screening', async () => {
      const calls = [];
      let blocked = false;
      const gate = { check: async (input) => { calls.push(input); return blocked && input.vendorName === 'Listed Bad Partner' ? hit : { ok: true }; } };
      const h = harness({ screeningGate: gate, screeningRequired: true });
      const saved = await h.call('PUT', '/v1/vendor/profile', { partnerType: track, businessName: 'Listed Bad Partner' });
      assert.equal(saved.status, 200, JSON.stringify(saved.body));
      blocked = true;
      calls.length = 0;
      const r = await h.call('PATCH', '/v1/vendor/profile', { partnerType: 'local_vendor', businessName: null });
      assert.deepEqual([r.status, r.body.error], [403, 'vendor_screening_hit'], JSON.stringify(r.body));
      assert.deepEqual(calls, [{ vendorAddress: VENDOR, vendorName: 'Listed Bad Partner' }], 'prior business name and wallet are screened');
      const after = await h.store.getProfile(VENDOR);
      assert.equal(after.partnerType, track, 'downgrade not saved');
      assert.equal(after.businessName, 'Listed Bad Partner');
    });
  }

  it('a partner track with no name still checks the wallet before answering business_name_required', async () => {
    const calls = [];
    const gate = { check: async (input) => { calls.push(input); return walletHit; } };
    const h = harness({ screeningGate: gate, screeningRequired: true });
    const r = await h.call('PUT', '/v1/vendor/profile', { partnerType: 'freight_carrier' });
    assert.deepEqual([r.status, r.body.error], [403, 'vendor_screening_hit']);
    assert.deepEqual(calls, [{ vendorAddress: VENDOR, addressOnly: true }]);
    const clean = harness({ screeningGate: { check: async () => ({ ok: true }) }, screeningRequired: true });
    const missing = await clean.call('PUT', '/v1/vendor/profile', { partnerType: 'national_retail' });
    assert.deepEqual([missing.status, missing.body.reason], [503, 'business_name_required']);
  });
});

describe('vendor.html: QA fixes for Save profile', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', '..', 'web', 'vendor.html'), 'utf8');
  it('validates USDOT / MC before disabling Save profile and always re-enables it', () => {
    const usdot = html.indexOf("return bad($('#profUsdot'), ERRORS.invalid_usdot_number);");
    const mc = html.indexOf("return bad($('#profMc'), ERRORS.invalid_mc_number);");
    const disable = html.indexOf("$('#profSave').disabled = true;");
    assert.ok(usdot > 0 && mc > 0 && disable > 0);
    assert.ok(usdot < disable && mc < disable, 'validation runs before the button is disabled');
    assert.ok(html.includes("finally {\n      $('#profSave').disabled = false;"));
  });
  it('shows the business-name message for reason business_name_required', () => {
    assert.ok(html.includes("b.reason === 'business_name_required' && ERRORS.business_name_required"));
  });
});
