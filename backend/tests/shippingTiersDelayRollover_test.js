'use strict';

/**
 * Logistics-based shipping tiers (immutable snapshots, domestic_express fallback), the vendor
 * delayed_in_transit flag, and the zero-custody active-transit rollover prompt.
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const xrpl = require('xrpl');

const tiers = require('../src/shippingTiers');
const rp = require('../src/rolloverPrompt');
const { shipmentCutoffStatus } = require('../src/deliveryConfirmation');
const { assertCancelAfterWithinCredentialExpiration } = require('../src/credentialLifecycle');
const { buildDonorEscrowRollover } = require('../src/donorGifts');
const { resolveNeedShippingTier, validateNeedInput, presentNeed } = require('../src/charityPortal');
const { getProtocolCounters, resetProtocolCounters } = require('../src/monitoring');
const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryVendorStore } = require('../src/vendorStore');
const { createMemoryReviewStore } = require('../src/reviewStore');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const { createApiServer } = require('../src/api');
const { createFakeApplicationStore } = require('./helpers/fakeApplicationStore');
const { createFakeXamanClient } = require('./helpers/xamanFake');
const { createFakeLedger } = require('./helpers/deliveryApiSuite');
const { fullSession } = require('./helpers/accountSession');
const { generateConditionPair } = require('../src/condition');

const HOUR = 3600;
const DAY = 24 * HOUR;

describe('shipping tiers catalog', () => {
  it('defines the five logistics tiers with exact cutoff, min CancelAfter, and min credential windows', () => {
    const expect = {
      same_day_local: [86400, 48 * HOUR, 72 * HOUR],
      domestic_express: [259200, 96 * HOUR, 120 * HOUR],
      freight_pallet: [7 * DAY, 8 * DAY, 9 * DAY],
      crew_dispatch: [14 * DAY, 15 * DAY, 16 * DAY],
      international_customs: [14 * DAY, 15 * DAY, 16 * DAY],
    };
    assert.deepEqual(tiers.SHIPPING_TIER_IDS, Object.keys(expect));
    for (const [id, [cutoff, minCancel, minCred]] of Object.entries(expect)) {
      const t = tiers.SHIPPING_TIERS[id];
      assert.equal(t.shippingCutoffSeconds, cutoff, id);
      assert.equal(t.minCancelAfterSeconds, minCancel, id);
      assert.equal(t.minCredentialRemainingSeconds, minCred, id);
      assert.ok(Object.isFrozen(t));
    }
    assert.ok(Object.isFrozen(tiers.SHIPPING_TIERS));
    assert.equal(tiers.DEFAULT_SHIPPING_TIER, 'domestic_express');
    assert.equal(tiers.CREDENTIAL_BUFFER_SEC, 24 * HOUR);
    assert.equal(tiers.MIN_FULFILLMENT_WINDOW_SEC, 24 * HOUR);
  });

  it('defaults omitted tiers to domestic_express and rejects unknown tier names', () => {
    assert.equal(tiers.normalizeShippingTier(undefined), 'domestic_express');
    assert.equal(tiers.normalizeShippingTier(null), 'domestic_express');
    assert.equal(tiers.normalizeShippingTier('freight_pallet'), 'freight_pallet');
    for (const bad of ['local_verinow', 'DOMESTIC_EXPRESS', 42, {}, 'ground_freight']) {
      assert.throws(() => tiers.normalizeShippingTier(bad), (e) => e.code === 'invalid_shipping_tier');
    }
  });

  it('falls back to domestic_express (259,200s) when the tier or cutoff is null / missing', () => {
    for (const rec of [null, undefined, {}, { shippingTier: null, shippingCutoffSeconds: null },
      { shippingTier: 'freight_pallet' }, { shippingCutoffSeconds: 604800 }, { shippingTier: 'bogus', shippingCutoffSeconds: 1 }]) {
      const snap = tiers.shippingSnapshotOf(rec);
      assert.equal(snap.shippingTier, 'domestic_express');
      assert.equal(snap.shippingCutoffSeconds, 259200);
      assert.equal(snap.snapshotted, false);
    }
  });

  it('keeps the stored cutoff even if a tier default changes later (immutable snapshot)', () => {
    const stored = { shippingTier: 'freight_pallet', shippingCutoffSeconds: 604800 };
    const catalogCopy = { ...tiers.SHIPPING_TIERS.freight_pallet, shippingCutoffSeconds: 3 * DAY };
    assert.equal(catalogCopy.shippingCutoffSeconds, 3 * DAY);
    assert.equal(tiers.shippingSnapshotOf(stored).shippingCutoffSeconds, 604800);
    assert.throws(() => { tiers.SHIPPING_TIERS.freight_pallet.shippingCutoffSeconds = 1; }, TypeError);
  });

  it('wires each tier cutoff into the shippable window and credential checks at the exact boundary', () => {
    const nowMs = Date.parse('2026-12-20T18:00:00.000Z');
    const nowRipple = xrpl.unixTimeToRippleTime(nowMs);
    for (const id of tiers.SHIPPING_TIER_IDS) {
      const t = tiers.SHIPPING_TIERS[id];
      const base = { nowRipple, shipmentCutoffSeconds: t.shippingCutoffSeconds, enforceMinShippableWindow: true };
      // CancelAfter exactly at cutoff + 24h floor is accepted; one second earlier is rejected.
      assert.equal(assertCancelAfterWithinCredentialExpiration({ ...base, cancelAfter: nowRipple + t.minCancelAfterSeconds }).ok, true, id);
      assert.throws(() => assertCancelAfterWithinCredentialExpiration({ ...base, cancelAfter: nowRipple + t.minCancelAfterSeconds - 1 }),
        (e) => e.code === 'cancel_after_within_shipment_cutoff' && e.requiredSeconds === t.minCancelAfterSeconds, id);
      // Credential remaining exactly at cutoff + 24h + 24h passes; one second less is credential_window_too_short.
      assert.equal(assertCancelAfterWithinCredentialExpiration({
        ...base, cancelAfter: nowRipple + t.minCancelAfterSeconds, credentialExpiration: nowRipple + t.minCredentialRemainingSeconds,
      }).ok, true, id);
      assert.throws(() => assertCancelAfterWithinCredentialExpiration({
        ...base, cancelAfter: nowRipple + t.minCancelAfterSeconds, credentialExpiration: nowRipple + t.minCredentialRemainingSeconds - 1,
      }), (e) => e.code === 'credential_window_too_short' && e.requiredSeconds === t.minCredentialRemainingSeconds, id);
      // Shipment cutoff: remaining === cutoff is blocked (<=), one second more is open.
      assert.equal(shipmentCutoffStatus(nowRipple + t.shippingCutoffSeconds, nowMs, t.shippingCutoffSeconds).blocked, true, id);
      const open = shipmentCutoffStatus(nowRipple + t.shippingCutoffSeconds + 1, nowMs, t.shippingCutoffSeconds);
      assert.equal(open.blocked, false, id);
      assert.equal(open.shippingCutoffRemainingSec, 1, id);
    }
  });

  it('rollover uses the original escrow tier snapshot for its minimum shippable window', () => {
    const nowMs = Date.parse('2026-12-20T18:00:00.000Z');
    const nowRipple = xrpl.unixTimeToRippleTime(nowMs);
    const donor = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
    const vendor = 'rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY';
    const need = { id: '3f0c1d2e-4b5a-4c6d-8e7f-9a0b1c2d3e4f', vendorAddress: vendor, destinationTag: 77, totalDrops: '42000000' };
    const escrow = {
      id: 'e1', status: 'funded', owner: donor, sequence: 5, destination: vendor, destinationTag: 77, amountDrops: '42000000',
      condition: 'A0258020' + '11'.repeat(32) + '810120', cancelAfter: nowRipple + 2 * DAY,
      shippingTier: 'crew_dispatch', shippingCutoffSeconds: 14 * DAY,
    };
    const args = { escrow, need, condition: 'A0258020' + '22'.repeat(32) + '810120', account: donor, nowMs };
    // 10 days from now is fine for domestic_express but below crew_dispatch's 15-day floor.
    assert.throws(() => buildDonorEscrowRollover({ ...args, newCancelAfter: nowRipple + 10 * DAY }),
      (e) => e.code === 'cancel_after_within_shipment_cutoff');
    assert.equal(buildDonorEscrowRollover({ ...args, newCancelAfter: nowRipple + 15 * DAY }).rollover.rolloverStatus, 'prepared');
    const legacy = { ...escrow, shippingTier: null, shippingCutoffSeconds: null };
    assert.equal(buildDonorEscrowRollover({ ...args, escrow: legacy, newCancelAfter: nowRipple + 10 * DAY }).rollover.rolloverStatus, 'prepared');
  });
});

describe('need shipping tier selection', () => {
  const nowMs = Date.parse('2026-12-20T18:00:00.000Z');
  const body = {
    item: 'Water pallets', quantity: 2, unitPriceXrp: '10', vendorName: 'Supply Co', vendorAddress: 'rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY',
    description: 'Pallets.', listingExpiresAt: new Date(nowMs + 20 * DAY * 1000).toISOString(), cancelAfterDays: 21,
  };

  it('accepts an optional shippingTier and rejects unknown names', () => {
    assert.equal(validateNeedInput(body, { nowMs }).shippingTier, undefined);
    assert.equal(validateNeedInput({ ...body, shippingTier: 'freight_pallet' }, { nowMs }).shippingTier, 'freight_pallet');
    assert.throws(() => validateNeedInput({ ...body, shippingTier: 'overnight' }, { nowMs }), (e) => e.code === 'invalid_shipping_tier' && e.field === 'shippingTier');
  });

  it('resolves snapshots: create default, explicit tier, edit keeps current when omitted', () => {
    assert.deepEqual(resolveNeedShippingTier({}), { shippingTier: 'domestic_express', shippingCutoffSeconds: 259200 });
    assert.deepEqual(resolveNeedShippingTier({ shippingTier: 'same_day_local' }), { shippingTier: 'same_day_local', shippingCutoffSeconds: 86400 });
    assert.deepEqual(resolveNeedShippingTier({}, { shippingTier: 'crew_dispatch', shippingCutoffSeconds: 1209600 }),
      { shippingTier: 'crew_dispatch', shippingCutoffSeconds: 1209600 });
    assert.deepEqual(resolveNeedShippingTier({}, { shippingTier: null, shippingCutoffSeconds: null }),
      { shippingTier: 'domestic_express', shippingCutoffSeconds: 259200 });
  });

  it('presents older needs without a tier as domestic_express', () => {
    const view = presentNeed({ id: 'n', status: 'open', listingExpiresAt: new Date(nowMs + DAY * 1000).toISOString(), cancelAfterDays: 5,
      unitPriceDrops: '1', totalDrops: '1', vendorAddress: 'rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY' }, { nowMs });
    assert.equal(view.shippingTier, 'domestic_express');
    assert.equal(view.shippingCutoffSeconds, 259200);
  });
});

describe('delayed_in_transit validation and eligibility', () => {
  it('requires a bounded reason and bounds optional notes', () => {
    assert.deepEqual(rp.validateDelayInput({ reason: '  Storm closed I-40  ' }), { reason: 'Storm closed I-40', trackingUpdate: null, carrierNote: null });
    assert.equal(rp.validateDelayInput({ reason: 'x', trackingUpdate: 'New ETA Friday', carrierNote: 'Dock delay' }).carrierNote, 'Dock delay');
    assert.throws(() => rp.validateDelayInput({}), (e) => e.code === 'delay_reason_required');
    assert.throws(() => rp.validateDelayInput({ reason: '   ' }), (e) => e.code === 'delay_reason_required');
    assert.throws(() => rp.validateDelayInput({ reason: 'a'.repeat(281) }), (e) => e.code === 'reason_too_long');
    assert.throws(() => rp.validateDelayInput({ reason: 'ok', trackingUpdate: 'a'.repeat(201) }), (e) => e.code === 'tracking_update_too_long');
    assert.throws(() => rp.validateDelayInput({ reason: 'ok', carrierNote: 'a'.repeat(501) }), (e) => e.code === 'carrier_note_too_long');
    assert.throws(() => rp.validateDelayInput({ reason: 'ok', status: 'delivered' }), (e) => e.code === 'unknown_field');
    assert.throws(() => rp.validateDelayInput({ reason: 5 }), (e) => e.code === 'invalid_reason');
  });

  it('only allows shipped, undelivered, unconfirmed, funded gifts', () => {
    const escrow = { id: 'e', status: 'funded' };
    const shipment = { status: 'in_transit' };
    assert.equal(rp.delayEligibility({ escrow, shipment, proof: null }).ok, true);
    assert.equal(rp.delayEligibility({ escrow, shipment: { status: 'pending' } }).ok, true);
    assert.equal(rp.delayEligibility({ escrow, shipment: null }).error, 'shipment_not_shipped');
    assert.equal(rp.delayEligibility({ escrow: { status: 'released' }, shipment }).error, 'gift_closed');
    assert.equal(rp.delayEligibility({ escrow: { status: 'refunded' }, shipment }).error, 'gift_closed');
    assert.equal(rp.delayEligibility({ escrow, shipment: { status: 'delivered' } }).error, 'shipment_already_delivered');
    assert.equal(rp.delayEligibility({ escrow, shipment, proof: { status: 'confirmed' } }).error, 'delivery_already_confirmed');
  });
});

describe('active-transit rollover prompt detector', () => {
  const nowMs = Date.parse('2026-12-20T18:00:00.000Z');
  const nowRipple = xrpl.unixTimeToRippleTime(nowMs);
  const escrow = (hoursLeft, extra = {}) => ({ id: 'esc-1', status: 'funded', cancelAfter: nowRipple + Math.round(hoursLeft * HOUR), ...extra });
  const shipped = { status: 'in_transit' };
  const delayed = { status: 'in_transit', delayedInTransit: true, delayReason: 'Storm', delayedAt: 'x' };

  it('does not prompt when more than 48h remain and nothing is delayed', () => {
    const r = rp.evaluateRolloverPrompt({ escrow: escrow(72), shipment: shipped, nowMs });
    assert.equal(r.needsRolloverPrompt, false);
    assert.equal(r.rolloverPromptStatus, null);
  });

  it('prompts at exactly 48h remaining (pending donor approval) with the 2x lockup warning', () => {
    const r = rp.evaluateRolloverPrompt({ escrow: escrow(48), shipment: shipped, nowMs });
    assert.equal(r.needsRolloverPrompt, true);
    assert.equal(r.rolloverPromptStatus, 'rollover_pending_unapproved');
    assert.equal(r.trigger, 'within_prompt_window');
    assert.equal(r.suggestedNewCancelAfter, nowRipple + 48 * HOUR + 7 * DAY);
    assert.ok(r.warnings.some((w) => /2x XRP lockup/.test(w)));
    assert.equal(r.originalReclaimable, false);
    assert.equal(r.custody, 'none');
    assert.equal(r.rolloverRoute, '/v1/donor/gifts/esc-1/rollover');
    assert.equal(rp.evaluateRolloverPrompt({ escrow: escrow(48.5), shipment: shipped, nowMs }).needsRolloverPrompt, false);
  });

  it('prompts immediately on delayed_in_transit even with plenty of time left', () => {
    const r = rp.evaluateRolloverPrompt({ escrow: escrow(24 * 10), shipment: delayed, nowMs });
    assert.equal(r.needsRolloverPrompt, true);
    assert.equal(r.trigger, 'delayed_in_transit');
    assert.equal(r.delayedInTransit, true);
  });

  it('does not prompt when not shipped, charity confirmed, or escrow closed', () => {
    assert.equal(rp.evaluateRolloverPrompt({ escrow: escrow(10), shipment: null, nowMs }).needsRolloverPrompt, false);
    assert.equal(rp.evaluateRolloverPrompt({ escrow: escrow(10), shipment: { status: 'delivered' }, nowMs }).needsRolloverPrompt, false);
    assert.equal(rp.evaluateRolloverPrompt({ escrow: escrow(10), shipment: delayed, charityConfirmed: true, nowMs }).needsRolloverPrompt, false);
    assert.equal(rp.evaluateRolloverPrompt({ escrow: escrow(10, { status: 'released' }), shipment: delayed, nowMs }).needsRolloverPrompt, false);
  });

  it('marks rollover_submitted once the donor prepared a replacement, and flags reclaim after CancelAfter', () => {
    const r = rp.evaluateRolloverPrompt({ escrow: escrow(10), shipment: delayed, nowMs, rolloverSubmitted: true });
    assert.equal(r.needsRolloverPrompt, false);
    assert.equal(r.rolloverPromptStatus, 'rollover_submitted');
    const after = rp.evaluateRolloverPrompt({ escrow: escrow(-1), shipment: delayed, nowMs, rolloverSubmitted: true });
    assert.equal(after.originalReclaimable, true);
    assert.equal(after.rolloverPromptStatus, 'rollover_submitted');
    assert.equal(rp.evaluateRolloverPrompt({ escrow: escrow(0), shipment: delayed, nowMs }).needsRolloverPrompt, false);
  });

  it('clamps the suggested CancelAfter to the credential buffer and uses the escrow tier snapshot', () => {
    const r = rp.evaluateRolloverPrompt({
      escrow: escrow(24, { shippingTier: 'freight_pallet', shippingCutoffSeconds: 7 * DAY }), shipment: delayed, nowMs,
      credentialExpiration: nowRipple + 5 * DAY,
    });
    assert.equal(r.shippingTier, 'freight_pallet');
    // Clamped to credential expiration - 24h = 4 days, which is below freight_pallet's 8-day shippable floor.
    assert.equal(r.suggestedNewCancelAfter, null);
    assert.ok(r.warnings.some((w) => /credential expires/.test(w)));
    const fits = rp.evaluateRolloverPrompt({
      escrow: escrow(24, { shippingTier: 'same_day_local', shippingCutoffSeconds: DAY }), shipment: delayed, nowMs,
      credentialExpiration: nowRipple + 5 * DAY,
    });
    assert.equal(fits.suggestedNewCancelAfter, nowRipple + 4 * DAY);
    assert.ok(fits.suggestedNewCancelAfter > fits.cancelAfter);
    const legacy = rp.evaluateRolloverPrompt({ escrow: escrow(24), shipment: delayed, nowMs });
    assert.equal(legacy.shippingTier, 'domestic_express');
    assert.equal(legacy.shippingCutoffSeconds, 259200);
  });
});

// ---------------------------------------------------------------------- API

describe('shipping tiers + delayed_in_transit API (memory stores)', () => {
  let server;
  let base;
  let clock = Math.floor(Date.now() / 1000) * 1000;
  const DAYMS = DAY * 1000;
  const xaman = createFakeXamanClient();
  const ledger = createFakeLedger();
  const reviewStore = createMemoryReviewStore();
  const applicationStore = createFakeApplicationStore();
  const portalStore = createMemoryCharityPortalStore({ resolveCharity: (id) => applicationStore.getForReview(id) });
  const deliveryStore = createMemoryDeliveryStore();
  const vendorStore = createMemoryVendorStore();
  const charity = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const vendor = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const otherVendor = xrpl.Wallet.generate();
  const donor = xrpl.Wallet.generate();
  const { condition } = generateConditionPair();
  const sha = (t) => createHash('sha256').update(t).digest('hex');
  let walletToken;
  let vendorSession;
  let otherVendorSession;
  const EIN = '123456789';

  const call = async (method, path, { body, token, account } = {}) => {
    const response = await fetch(base + path, {
      method,
      headers: {
        ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...(account ? { 'x-verichar-account-session': account } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let json = null;
    try { json = await response.json(); } catch { json = null; }
    return { status: response.status, body: json };
  };

  async function charitySignIn() {
    const st = await call('POST', '/v1/charity/xaman/start', { body: { ein: EIN } });
    xaman.sign(xaman.last().uuid, charity);
    const fin = await call('POST', '/v1/charity/xaman/finalize', { body: { requestId: st.body.requestId, requestSecret: st.body.requestSecret } });
    assert.equal(fin.status, 201);
    walletToken = fin.body.session.token;
  }

  const needBody = (o = {}) => ({
    item: 'Water pallets', quantity: 4, unitPriceXrp: '4.2', vendorName: 'Lakeside Supply',
    vendorAddress: vendor.classicAddress, description: 'Pallets of water.',
    listingExpiresAt: new Date(clock + 20 * DAYMS).toISOString(), cancelAfterDays: 30, ...o,
  });

  let seq = 300;
  async function fundNeed(need, daysLeft) {
    seq += 1;
    ledger.add({
      owner: donor.classicAddress, sequence: seq, destination: vendor.classicAddress, destinationTag: need.destinationTag,
      amount: need.totalDrops, condition, cancelAfter: xrpl.unixTimeToRippleTime(clock) + Math.round(daysLeft * DAY), finishAfter: null,
      createTxHash: sha(`create${seq}`).toUpperCase(), createdAt: new Date(clock).toISOString(), createLedgerIndex: 9000 + seq,
    });
    const linked = await call('POST', `/v1/deliveries/needs/${need.id}/escrows`, { body: { owner: donor.classicAddress, sequence: seq } });
    assert.equal(linked.status, 201, JSON.stringify(linked.body));
    return linked.body.escrow;
  }

  before(async () => {
    server = createApiServer({
      tokenRecords: [],
      corsOrigins: ['https://verichar.net'],
      applicationStore,
      applicationDataKey: Buffer.alloc(32, 9).toString('hex'),
      verifyApplication: async () => true,
      walletProofNonces: createMemoryNonceStore(),
      charityPortalStore: portalStore,
      rateLimiter: null,
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
      resolveCharity: (id) => applicationStore.getForReview(id),
      reviewStore,
      xamanClient: xaman,
      emailSender: { name: 'test', send: async () => {} },
      verifyEmailChallenge: async (t) => t === 'human',
      portalUrl: 'https://verichar.net/charity',
      now: () => clock,
      codeHash: 'c'.repeat(40),
      vendorTrust: { trustedReceivers: new Set() },
      deliveryStore,
      deliveryLedger: ledger,
      vendorStore,
      accountSecurityStore: createMemoryAccountSecurityStore(),
      accountSecurityEnforced: false,
      screeningGate: { async check() { return { ok: true }; } },
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${server.address().port}`;
    const created = await call('POST', '/v1/applications', {
      body: {
        kind: 'charity', organizationName: 'Lakeside Community Health', contactName: 'Coordinator', contactEmail: 'office@example.org',
        taxId: '12-3456789', xrplAccount: charity.classicAddress, publicListing: true,
        publicSummary: 'Clinic.', privacyConsent: true, challengeToken: 'ok',
      },
    });
    assert.equal(created.status, 201, JSON.stringify(created.body));
    await applicationStore.review ? null : null;
    Object.assign(applicationStore.rows.get(created.body.application.id), { status: 'verified', xrpl_account: charity.classicAddress });
    await charitySignIn();
    vendorSession = (await fullSession(base, 'vendor', vendor, () => clock)).token;
    otherVendorSession = (await fullSession(base, 'vendor', otherVendor, () => clock)).token;
  });

  after(() => { if (server) server.close(); });

  it('charity creates needs with an optional tier, defaults to domestic_express, and rejects unknown tiers', async () => {
    const d = await call('POST', '/v1/charity/needs', { token: walletToken, body: needBody() });
    assert.equal(d.status, 201, JSON.stringify(d.body));
    assert.equal(d.body.need.shippingTier, 'domestic_express');
    assert.equal(d.body.need.shippingCutoffSeconds, 259200);
    const f = await call('POST', '/v1/charity/needs', { token: walletToken, body: needBody({ shippingTier: 'freight_pallet' }) });
    assert.equal(f.status, 201);
    assert.equal(f.body.need.shippingTier, 'freight_pallet');
    assert.equal(f.body.need.shippingCutoffSeconds, 604800);
    const bad = await call('POST', '/v1/charity/needs', { token: walletToken, body: needBody({ shippingTier: 'overnight' }) });
    assert.equal(bad.status, 400);
    assert.equal(bad.body.error, 'invalid_shipping_tier');
    // Edit without shippingTier keeps the tier; edit with one changes it.
    const keep = await call('POST', `/v1/charity/needs/${f.body.need.id}`, { token: walletToken, body: needBody({ item: 'Water pallets (x)' }) });
    assert.equal(keep.status, 200, JSON.stringify(keep.body));
    assert.equal(keep.body.need.shippingTier, 'freight_pallet');
    const change = await call('POST', `/v1/charity/needs/${f.body.need.id}`, { token: walletToken, body: needBody({ shippingTier: 'crew_dispatch' }) });
    assert.equal(change.body.need.shippingTier, 'crew_dispatch');
    assert.equal(change.body.need.shippingCutoffSeconds, 1209600);
    const cfg = await call('GET', '/v1/charity/portal-config');
    assert.equal(cfg.body.shippingTiers.length, 5);
  });

  it('snapshots the tier on the escrow, keeps it after the need changes, and drives the vendor countdown', async () => {
    const n = await call('POST', '/v1/charity/needs', { token: walletToken, body: needBody({ shippingTier: 'freight_pallet' }) });
    const escrow = await fundNeed(n.body.need, 20);
    const stored = await deliveryStore.getEscrow(escrow.id);
    assert.equal(stored.shippingTier, 'freight_pallet');
    assert.equal(stored.shippingCutoffSeconds, 604800);
    // Charity later changes the need's tier; the in-flight escrow keeps its snapshot.
    const edit = await call('POST', `/v1/charity/needs/${n.body.need.id}`, { token: walletToken, body: needBody({ shippingTier: 'same_day_local' }) });
    assert.equal(edit.body.need.shippingTier, 'same_day_local');
    const list = await call('GET', '/v1/vendor/shipments', { account: vendorSession });
    assert.equal(list.status, 200);
    const cutoff = list.body.escrowCutoffs[escrow.id];
    assert.equal(cutoff.cutoffSeconds, 604800);
    assert.equal(cutoff.shippingTier, 'freight_pallet');
    assert.equal(cutoff.shippingCutoffRemainingSec, 20 * DAY - 604800);
  });

  it('older escrows without a snapshot use domestic_express (72h)', async () => {
    const n = await call('POST', '/v1/charity/needs', { token: walletToken, body: needBody() });
    const escrow = await fundNeed(n.body.need, 10);
    const stored = await deliveryStore.getEscrow(escrow.id);
    stored.shippingTier = null;
    stored.shippingCutoffSeconds = null;
    // Simulate a pre-tier row by clearing the stored snapshot in the memory store copy path.
    const list = await call('GET', '/v1/vendor/shipments', { account: vendorSession });
    assert.equal(list.body.escrowCutoffs[escrow.id].cutoffSeconds, 259200);
  });

  it('vendor flags a shipped order delayed_in_transit; charity and donor views show it with a rollover prompt', async () => {
    resetProtocolCounters();
    const n = await call('POST', '/v1/charity/needs', { token: walletToken, body: needBody({ shippingTier: 'freight_pallet' }) });
    const escrow = await fundNeed(n.body.need, 12);
    const delay = (body, account = vendorSession) => call('POST', `/v1/vendor/shipments/${escrow.id}/delay`, { account, body });

    const notShipped = await delay({ reason: 'Storm' });
    assert.deepEqual([notShipped.status, notShipped.body.error], [409, 'shipment_not_shipped']);
    const attach = await call('POST', `/v1/vendor/shipments/${escrow.id}`, { account: vendorSession, body: { carrier: 'ups', trackingNumber: '1Z999AA10123456784' } });
    assert.equal(attach.status, 201, JSON.stringify(attach.body));

    assert.equal((await delay({ reason: 'Storm' }, otherVendorSession)).status, 404);
    assert.equal((await delay({})).body.error, 'delay_reason_required');
    assert.equal((await delay({ reason: 'x', foo: 1 })).body.error, 'unknown_field');
    assert.equal((await call('GET', `/v1/vendor/shipments/${escrow.id}/delay`, { account: vendorSession })).status, 405);

    const ok = await delay({ reason: 'LTL dock missed after storm', trackingUpdate: 'New ETA in 6 days', carrierNote: 'Carrier says weather hold' });
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    assert.equal(ok.body.delay.status, 'delayed_in_transit');
    assert.equal(ok.body.delay.reason, 'LTL dock missed after storm');
    assert.ok(ok.body.delay.delayedAt);
    assert.equal(ok.body.rolloverPrompt.needsRolloverPrompt, true);
    assert.equal(ok.body.rolloverPrompt.rolloverPromptStatus, 'rollover_pending_unapproved');
    assert.ok(ok.body.rolloverPrompt.warnings.some((w) => /2x XRP lockup/.test(w)));
    const counters = getProtocolCounters();
    assert.equal(counters.shipment_delayed_in_transit, 1);
    assert.equal(counters.rollover_prompt_triggered, 1);

    const vlist = await call('GET', '/v1/vendor/shipments', { account: vendorSession });
    const mine = vlist.body.shipments.find((x) => x.escrowId === escrow.id);
    assert.equal(mine.delay.reason, 'LTL dock missed after storm');
    assert.equal(mine.rolloverPrompt.needsRolloverPrompt, true);

    const charityView = await call('GET', '/v1/charity/deliveries', { token: walletToken });
    assert.equal(charityView.status, 200);
    const cg = charityView.body.needs.flatMap((x) => x.gifts).find((g) => g.escrow.id === escrow.id);
    assert.equal(cg.delay.status, 'delayed_in_transit');
    assert.equal(cg.shippingTier, 'freight_pallet');
    assert.equal(cg.rolloverPrompt.rolloverPromptStatus, 'rollover_pending_unapproved');

    const donorView = await call('GET', `/v1/donor/gifts?account=${donor.classicAddress}`);
    assert.equal(donorView.status, 200);
    const dg = donorView.body.gifts.find((g) => g.escrow.id === escrow.id);
    assert.equal(dg.delay.reason, 'LTL dock missed after storm');
    assert.equal(dg.delay.trackingUpdate, 'New ETA in 6 days');
    assert.equal(dg.rolloverPrompt.needsRolloverPrompt, true);
    assert.equal(dg.rolloverPrompt.originalReclaimable, false);

    // Public need view does not expose the delay.
    const pub = await call('GET', `/v1/deliveries/needs/${n.body.need.id}`);
    assert.equal(JSON.stringify(pub.body).includes('LTL dock missed'), false);
  });
});
