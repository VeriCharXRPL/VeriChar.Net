'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { randomUUID, createHash } = require('node:crypto');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const { Pool } = require('pg');
const { createApiServer } = require('../src/api');
const { createMemoryVeriNowStore, createPgVeriNowStore } = require('../src/verinowStore');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryDonorStore } = require('../src/donorStore');
const { createMemoryVendorStore } = require('../src/vendorStore');
const { runMigrations, MIGRATIONS_DIRECTORY } = require('../src/migrate');
const sha256 = (v) => createHash('sha256').update(v, 'utf8').digest('hex');

// Anchor applications seal the applicant wallet with the application-data key.
if (!process.env.APPLICATION_DATA_KEY) process.env.APPLICATION_DATA_KEY = '5a'.repeat(32);

const REVIEWER_TOKEN = 'verinow-test-reviewer-token-0123456789abcdef';
const READONLY_TOKEN = 'verinow-test-readonly-token-0123456789abcdef';
const PG_URL = process.env.CHARITY_PORTAL_TEST_DATABASE_URL || '';

function makeClearGate(overrides = {}) {
  return {
    async check(input) {
      if (typeof overrides.onCheck === 'function') return overrides.onCheck(input);
      return { ok: true };
    },
  };
}

async function startServer({
  verinowEnv = { VERINOW_TESTNET: 'enabled' },
  screeningGate = makeClearGate(),
  verinowStore = createMemoryVeriNowStore(),
  portalStore = createMemoryCharityPortalStore(),
  deliveryStore = createMemoryDeliveryStore(),
  donorStore = createMemoryDonorStore(),
  vendorStore = createMemoryVendorStore(),
  emailSender = null,
  controlledAddresses = new Set(),
  now = () => Date.now(),
  xamanClient = null,
  walletProofNonces = null,
} = {}) {
  const server = createApiServer({
    tokenRecords: [
      { tenantId: 'reviewer-1', keyHash: sha256(REVIEWER_TOKEN), scopes: ['applications:review'] },
      { tenantId: 'reader-1', keyHash: sha256(READONLY_TOKEN), scopes: ['applications:read'] },
    ],
    verinowEnv,
    railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: JSON.stringify([...controlledAddresses]) },
    screeningGate,
    verinowStore,
    charityPortalStore: portalStore,
    deliveryStore,
    donorStore,
    vendorStore,
    emailSender,
    xamanClient,
    walletProofNonces,
    verifyVeriNowChallenge: async () => true,
    now,
    rateLimiter: null,
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const base = 'http://127.0.0.1:' + port;
  return {
    server,
    base,
    stores: { verinowStore, portalStore, deliveryStore, donorStore, vendorStore },
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

async function req(base, method, urlPath, { body, token, headers = {} } = {}) {
  const h = { ...headers };
  if (token) h.authorization = 'Bearer ' + token;
  if (body !== undefined) h['content-type'] = 'application/json';
  const res = await fetch(base + urlPath, {
    method,
    headers: h,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const json = await res.json();
  return { status: res.status, json, headers: res.headers };
}

function govApplicantPayload(address, overrides = {}) {
  return {
    applicantType: 'fema_agency',
    organizationName: 'FEMA Region 4 Emergency Operations',
    jurisdiction: 'Florida, US',
    xrplAddress: address,
    publicRecord: {
      source: 'fema_directory',
      recordId: 'FEMA-R4-2026-001',
      officialDomain: 'fema.gov',
      sourceUrl: 'https://www.fema.gov/about/organization/region-4',
    },
    officialEmail: {
      address: 'ops@fema.gov',
    },
    ...overrides,
  };
}

function charityApplicantPayload(address, overrides = {}) {
  return {
    applicantType: 'relief_charity',
    organizationName: 'Gulf Coast Disaster Relief Inc',
    jurisdiction: 'Texas, US',
    xrplAddress: address,
    publicRecord: {
      source: 'irs_exempt_organizations',
      recordId: 'IRS-EO-990000101',
      officialDomain: 'gulfcoastrelief.org',
      sourceUrl: 'https://apps.irs.gov/app/eos/',
      ein: '12-3456789',
      subsectionCode: '03',
      revoked: false,
    },
    officialEmail: {
      address: 'director@gulfcoastrelief.org',
    },
    ...overrides,
  };
}

describe('VeriNow API: fail-closed gate (VERINOW_TESTNET)', () => {
  it('returns 503 verinow_disabled on every /v1/verinow/* route when VERINOW_TESTNET is unset', async () => {
    const srv = await startServer({ verinowEnv: {} });
    try {
      const s = await req(srv.base, 'GET', '/v1/verinow/status');
      assert.equal(s.status, 503);
      assert.equal(s.json.error, 'verinow_disabled');

      const n = await req(srv.base, 'GET', '/v1/verinow/needs');
      assert.equal(n.status, 503);
      assert.equal(n.json.error, 'verinow_disabled');

      const a = await req(srv.base, 'POST', '/v1/verinow/applicants', {
        body: govApplicantPayload(xrpl.Wallet.generate().address),
      });
      assert.equal(a.status, 503);
      assert.equal(a.json.error, 'verinow_disabled');
    } finally {
      await srv.close();
    }
  });

  it('opens /v1/verinow/status with shippingTiers (including crew_dispatch) and invariants when VERINOW_TESTNET=enabled', async () => {
    const srv = await startServer({ verinowEnv: { VERINOW_TESTNET: 'enabled' } });
    try {
      const res = await req(srv.base, 'GET', '/v1/verinow/status');
      assert.equal(res.status, 200);
      assert.equal(res.json.wing, 'emergencyRelief');
      assert.equal(res.json.gate.allowed, true);
      assert.equal(res.json.defaultShippingTier, 'crew_dispatch');
      assert.equal(res.json.invariants.zeroCustody, true);
      assert.equal(res.json.invariants.platformFeePercent, 0);
      assert.equal(res.json.invariants.releaseConditionPool, false);
      assert.equal(res.json.invariants.perNeedEscrow, true);
      const crew = res.json.shippingTiers.find((t) => t.id === 'crew_dispatch');
      assert.ok(crew, 'crew_dispatch tier present');
      assert.equal(crew.shippingCutoffSeconds, 14 * 86400);
      assert.ok(res.json.reliefCategories.includes('linemen_power_restoration'));
      assert.ok(res.json.reliefCategories.includes('debris_removal'));
      assert.ok(res.json.reliefCategories.includes('temporary_housing_shelter'));
    } finally {
      await srv.close();
    }
  });
});

describe('VeriNow API: applicant registration, email challenge, OFAC screening, and reviewer verification', () => {
  it('registers government & charity applicants, enforces email challenge-response, and verifies via validateReliefApplicant', async () => {
    const sent = [];
    const emailSender = { async send(msg) { sent.push(msg); } };
    const nowMs = Date.parse('2026-12-25T12:00:00Z');
    const srv = await startServer({ emailSender, now: () => nowMs });
    try {
      const govAddr = xrpl.Wallet.generate().address;
      const reg = await req(srv.base, 'POST', '/v1/verinow/applicants', {
        body: govApplicantPayload(govAddr),
      });
      assert.equal(reg.status, 201);
      assert.equal(reg.json.applicant.status, 'pending');
      assert.equal(reg.json.applicant.applicantKind, 'government');
      assert.equal(reg.json.emailChallengeIssued, true);
      assert.equal(reg.json.verification.valid, false);
      assert.equal(sent.length, 1);
      const codeMatch = /code is: ([A-Za-z0-9_-]+)/.exec(sent[0].text);
      assert.ok(codeMatch, 'challenge code emailed');
      const code = codeMatch[1];

      // Duplicate XRPL address -> 409
      const dup = await req(srv.base, 'POST', '/v1/verinow/applicants', {
        body: govApplicantPayload(govAddr),
      });
      assert.equal(dup.status, 409);
      assert.equal(dup.json.error, 'applicant_address_taken');

      const id = reg.json.applicant.id;

      // Wrong email code -> 403
      const badCode = await req(srv.base, 'POST', '/v1/verinow/applicants/' + id + '/verify-email', {
        body: { code: 'wrong-code-123' },
      });
      assert.equal(badCode.status, 403);
      assert.equal(badCode.json.error, 'invalid_email_challenge');

      // Valid email challenge -> 200 (officialEmail.verified = true, method = challenge_response)
      const goodCode = await req(srv.base, 'POST', '/v1/verinow/applicants/' + id + '/verify-email', {
        body: { code },
      });
      assert.equal(goodCode.status, 200);
      assert.equal(goodCode.json.applicant.officialEmail.verified, true);
      assert.equal(goodCode.json.applicant.officialEmail.method, 'challenge_response');

      // Reusing consumed code -> 409
      const replay = await req(srv.base, 'POST', '/v1/verinow/applicants/' + id + '/verify-email', {
        body: { code },
      });
      assert.equal(replay.status, 409);
      assert.equal(replay.json.error, 'email_challenge_expired');

      // Reviewer auth required
      const unauth = await req(srv.base, 'POST', '/v1/verinow/applicants/' + id + '/verify', {
        body: { decision: 'verify' },
      });
      assert.equal(unauth.status, 401);

      const wrongScope = await req(srv.base, 'POST', '/v1/verinow/applicants/' + id + '/verify', {
        token: READONLY_TOKEN,
        body: { decision: 'verify' },
      });
      assert.equal(wrongScope.status, 403);
      assert.equal(wrongScope.json.error, 'insufficient_scope');

      // Incomplete verification (publicRecord still pending & onboarding incomplete) -> 422
      const incomplete = await req(srv.base, 'POST', '/v1/verinow/applicants/' + id + '/verify', {
        token: REVIEWER_TOKEN,
        body: { decision: 'verify' },
      });
      assert.equal(incomplete.status, 422);
      assert.equal(incomplete.json.error, 'applicant_verification_failed');
      assert.ok(incomplete.json.errors.includes('public_record_not_matched'));
      assert.ok(incomplete.json.errors.includes('onboarding_incomplete'));

      // Complete verification -> 200 verified
      const verified = await req(srv.base, 'POST', '/v1/verinow/applicants/' + id + '/verify', {
        token: REVIEWER_TOKEN,
        body: {
          decision: 'verify',
          publicRecord: { matchResult: 'matched' },
          onboarding: { status: 'complete' },
        },
      });
      assert.equal(verified.status, 200);
      assert.equal(verified.json.applicant.status, 'verified');
      assert.equal(verified.json.applicant.verifiedBy, 'reviewer-1');
      assert.ok(verified.json.applicant.applicationId);
      assert.equal(verified.json.verification.valid, true);

      // Charity applicant with free personal email fails validation (422)
      const charityAddr = xrpl.Wallet.generate().address;
      const cReg = await req(srv.base, 'POST', '/v1/verinow/applicants', {
        body: charityApplicantPayload(charityAddr, { officialEmail: { address: 'boss@gmail.com' } }),
      });
      assert.equal(cReg.status, 201);
      const cBad = await req(srv.base, 'POST', '/v1/verinow/applicants/' + cReg.json.applicant.id + '/verify', {
        token: REVIEWER_TOKEN,
        body: {
          decision: 'verify',
          publicRecord: { matchResult: 'matched' },
          officialEmail: { verified: true, method: 'challenge_response' },
          onboarding: { status: 'complete' },
        },
      });
      assert.equal(cBad.status, 422);
      assert.ok(cBad.json.errors.includes('official_email_free_mailbox_forbidden'));
    } finally {
      await srv.close();
    }
  });

  it('enforces fail-closed OFAC screening and input validation on registration', async () => {
    const sanctioned = xrpl.Wallet.generate().address;
    const custodial = xrpl.Wallet.generate().address;
    const srv = await startServer({
      controlledAddresses: new Set([custodial]),
      screeningGate: makeClearGate({
        onCheck: ({ vendorAddress }) => (vendorAddress === sanctioned
          ? { ok: false, status: 403, error: 'vendor_screening_hit', list: 'ofac_sdn' }
          : { ok: true }),
      }),
    });
    try {
      const hit = await req(srv.base, 'POST', '/v1/verinow/applicants', {
        body: govApplicantPayload(sanctioned),
      });
      assert.equal(hit.status, 403);
      assert.equal(hit.json.error, 'applicant_screening_hit');

      const cust = await req(srv.base, 'POST', '/v1/verinow/applicants', {
        body: govApplicantPayload(custodial),
      });
      assert.equal(cust.status, 403);
      assert.equal(cust.json.error, 'custodial_address_rejected');

      const badField = await req(srv.base, 'POST', '/v1/verinow/applicants', {
        body: { ...govApplicantPayload(xrpl.Wallet.generate().address), extraField: 'nope' },
      });
      assert.equal(badField.status, 400);
      assert.equal(badField.json.error, 'unknown_field');

      const wrongSource = await req(srv.base, 'POST', '/v1/verinow/applicants', {
        body: govApplicantPayload(xrpl.Wallet.generate().address, {
          publicRecord: { source: 'irs_exempt_organizations', recordId: 'X-1', officialDomain: 'fema.gov' },
        }),
      });
      assert.equal(wrongSource.status, 400);
      assert.equal(wrongSource.json.error, 'public_record_source_not_allowed');
    } finally {
      await srv.close();
    }
  });
});

describe('VeriNow API: relief needs, crew_dispatch shipping tier, shared escrow/rollover reuse, and pre-hooks', () => {
  it('creates relief needs with crew_dispatch default, enforces category/OFAC/CancelAfter, and surfaces shared escrow + rollover state', async () => {
    let nowMs = Date.parse('2026-12-25T12:00:00Z');
    const sanctionedVendor = xrpl.Wallet.generate().address;
    const srv = await startServer({
      now: () => nowMs,
      screeningGate: makeClearGate({
        onCheck: ({ vendorAddress }) => (vendorAddress === sanctionedVendor
          ? { ok: false, status: 403, error: 'vendor_screening_hit', list: 'ofac_sdn' }
          : { ok: true }),
      }),
    });
    try {
      const govAddr = xrpl.Wallet.generate().address;
      const vendorAddr = xrpl.Wallet.generate().address;
      const reg = await req(srv.base, 'POST', '/v1/verinow/applicants', {
        body: govApplicantPayload(govAddr, {
          categories: ['linemen_power_restoration', 'emergency_supplies'],
        }),
      });
      assert.equal(reg.status, 201);
      const applicantId = reg.json.applicant.id;

      // Unverified applicant cannot create relief needs -> 403
      const listingExpiresAt = new Date(nowMs + 30 * 86400 * 1000).toISOString();
      const beforeVerify = await req(srv.base, 'POST', '/v1/verinow/needs', {
        token: REVIEWER_TOKEN,
        body: {
          applicantId,
          reliefCategory: 'linemen_power_restoration',
          incidentName: 'Hurricane Helene Grid Restoration',
          jurisdiction: 'Pinellas County, FL',
          item: 'Linemen crew 3-day transformer restoration',
          quantity: 1,
          unitPriceXrp: '100',
          vendorName: 'Southeast Line Crews LLC',
          vendorAddress: vendorAddr,
          description: 'Emergency distribution feeder restoration for shelter corridor.',
          listingExpiresAt,
          cancelAfterDays: 21,
        },
      });
      assert.equal(beforeVerify.status, 403);
      assert.equal(beforeVerify.json.error, 'applicant_not_verified');

      // Verify applicant
      const ver = await req(srv.base, 'POST', '/v1/verinow/applicants/' + applicantId + '/verify', {
        token: REVIEWER_TOKEN,
        body: {
          decision: 'verify',
          publicRecord: { matchResult: 'matched' },
          officialEmail: { verified: true, method: 'challenge_response' },
          onboarding: { status: 'complete' },
        },
      });
      assert.equal(ver.status, 200);

      // Category not in applicant's allowedCategories -> 403
      const disallowedCat = await req(srv.base, 'POST', '/v1/verinow/needs', {
        token: REVIEWER_TOKEN,
        body: {
          applicantId,
          reliefCategory: 'debris_removal',
          incidentName: 'Hurricane Helene Cleanup',
          jurisdiction: 'Pinellas County, FL',
          item: 'Debris removal truck crew',
          quantity: 1,
          unitPriceXrp: '50',
          vendorName: 'Gulf Debris Contractors',
          vendorAddress: vendorAddr,
          description: 'Clear downed trees on main hospital road.',
          listingExpiresAt,
          cancelAfterDays: 21,
        },
      });
      assert.equal(disallowedCat.status, 403);
      assert.equal(disallowedCat.json.error, 'category_not_allowed');

      // CancelAfter too short for crew_dispatch (14d cutoff + 1d fulfillment = 15d min) -> 400
      const tooShort = await req(srv.base, 'POST', '/v1/verinow/needs', {
        token: REVIEWER_TOKEN,
        body: {
          applicantId,
          reliefCategory: 'linemen_power_restoration',
          incidentName: 'Hurricane Helene Grid Restoration',
          jurisdiction: 'Pinellas County, FL',
          item: 'Linemen crew 3-day transformer restoration',
          quantity: 1,
          unitPriceXrp: '100',
          vendorName: 'Southeast Line Crews LLC',
          vendorAddress: vendorAddr,
          description: 'Emergency distribution feeder restoration for shelter corridor.',
          listingExpiresAt,
          cancelAfterDays: 10,
        },
      });
      assert.equal(tooShort.status, 400);
      assert.equal(tooShort.json.error, 'cancel_after_too_short_for_shipping_tier');
      assert.equal(tooShort.json.shippingTier, 'crew_dispatch');
      assert.equal(tooShort.json.minCancelAfterDays, 15);

      // Sanctioned vendor -> 403 vendor_screening_hit
      const badVendor = await req(srv.base, 'POST', '/v1/verinow/needs', {
        token: REVIEWER_TOKEN,
        body: {
          applicantId,
          reliefCategory: 'linemen_power_restoration',
          incidentName: 'Hurricane Helene Grid Restoration',
          jurisdiction: 'Pinellas County, FL',
          item: 'Linemen crew 3-day transformer restoration',
          quantity: 1,
          unitPriceXrp: '100',
          vendorName: 'Blocked Utility LLC',
          vendorAddress: sanctionedVendor,
          description: 'Emergency distribution feeder restoration.',
          listingExpiresAt,
          cancelAfterDays: 21,
        },
      });
      assert.equal(badVendor.status, 403);
      assert.equal(badVendor.json.error, 'vendor_screening_hit');

      // Valid linemen need -> 201, defaults to crew_dispatch (14d), gets unique DestinationTag
      const created = await req(srv.base, 'POST', '/v1/verinow/needs', {
        token: REVIEWER_TOKEN,
        body: {
          applicantId,
          reliefCategory: 'linemen_power_restoration',
          incidentName: 'Hurricane Helene Grid Restoration',
          incidentCode: 'DR-4828-FL',
          jurisdiction: 'Pinellas County, FL',
          urgency: 'immediate',
          item: 'Linemen crew 3-day transformer restoration',
          quantity: 1,
          unitPriceXrp: '100',
          amountUsdCents: 250000,
          vendorName: 'Southeast Line Crews LLC',
          vendorAddress: vendorAddr,
          description: 'Emergency distribution feeder restoration for shelter corridor.',
          listingExpiresAt,
          cancelAfterDays: 21,
        },
      });
      assert.equal(created.status, 201);
      const needId = created.json.need.id;
      assert.equal(created.json.need.shippingTier, 'crew_dispatch');
      assert.equal(created.json.need.shippingCutoffSeconds, 14 * 86400);
      assert.equal(created.json.need.amountUsdCents, 250000);
      assert.ok(Number.isInteger(created.json.need.destinationTag) && created.json.need.destinationTag > 0);
      assert.equal(created.json.sharedEndpoints.startGift, '/v1/donor/needs/' + needId + '/gifts');
      assert.equal(created.json.sharedEndpoints.rolloverGift, '/v1/donor/gifts/:requestId/rollover');

      // Link a shared zero-custody escrow + delayed shipment and verify GET /v1/verinow/needs/:id/escrow
      const donorAddr = xrpl.Wallet.generate().address;
      const cancelAfterRipple = xrpl.unixTimeToRippleTime(nowMs + 12 * 3600 * 1000);
      const escrowId = randomUUID();
      const condition = 'A0258020' + 'AB'.repeat(32) + '810120';
      await srv.stores.deliveryStore.linkEscrow({
        id: escrowId,
        needId,
        owner: donorAddr,
        sequence: 42,
        condition,
        destination: vendorAddr,
        destinationTag: created.json.need.destinationTag,
        amountDrops: '100000000',
        cancelAfter: cancelAfterRipple,
        finishAfter: null,
        createTxHash: '11'.repeat(32),
        shippingTier: 'crew_dispatch',
        shippingCutoffSeconds: 14 * 86400,
      }, nowMs);

      await srv.stores.vendorStore.attachShipment({
        escrowId,
        needId,
        vendorAddress: vendorAddr,
        carrier: 'ups',
        trackingNumber: '1Z999AA10123456784',
        status: 'in_transit',
      }, nowMs);
      await srv.stores.vendorStore.markShipmentDelayed(escrowId, {
        reason: 'Bridge closed by floodwater; crew rerouting via US-19.',
      }, nowMs);

      const escRes = await req(srv.base, 'GET', '/v1/verinow/needs/' + needId + '/escrow');
      assert.equal(escRes.status, 200);
      assert.equal(escRes.json.escrow.id, escrowId);
      assert.equal(escRes.json.shippingTier, 'crew_dispatch');
      assert.equal(escRes.json.shipping.shippingTier, 'crew_dispatch');
      assert.equal(escRes.json.shipping.delay.delayedInTransit, true);
      assert.equal(escRes.json.rolloverPrompt.needsRolloverPrompt, true);
      assert.equal(escRes.json.sharedEndpoints.submitProof, '/v1/deliveries/escrows/' + escrowId + '/proofs');

      // Funded need cannot be withdrawn -> 409
      const badWithdraw = await req(srv.base, 'POST', '/v1/verinow/needs/' + needId + '/withdraw', {
        token: REVIEWER_TOKEN,
      });
      assert.equal(badWithdraw.status, 409);
      assert.equal(badWithdraw.json.error, 'need_already_funded');

      // List needs with category filter
      const listed = await req(srv.base, 'GET', '/v1/verinow/needs?category=linemen_power_restoration');
      assert.equal(listed.status, 200);
      assert.equal(listed.json.needs.length, 1);
      assert.equal(listed.json.needs[0].id, needId);

      // Suspending applicant blocks shared donor gift pre-hook -> 403 applicant_not_verified
      const susp = await req(srv.base, 'POST', '/v1/verinow/applicants/' + applicantId + '/verify', {
        token: REVIEWER_TOKEN,
        body: { decision: 'suspend', reason: 'Pending re-verification' },
      });
      assert.equal(susp.status, 200);
      assert.equal(susp.json.applicant.status, 'suspended');

      const blockedGift = await req(srv.base, 'POST', '/v1/donor/needs/' + needId + '/gifts', {
        body: { method: 'manual' },
      });
      assert.equal(blockedGift.status, 403);
      assert.equal(blockedGift.json.error, 'applicant_not_verified');
    } finally {
      await srv.close();
    }
  });

  it('shared-route pre-hook fails closed with 503 verinow_disabled when VERINOW_TESTNET is closed', async () => {
    const verinowStore = createMemoryVeriNowStore();
    const needId = randomUUID();
    await verinowStore.createReliefNeed({
      needId,
      applicantId: randomUUID(),
      reliefCategory: 'emergency_supplies',
      incidentName: 'Winter Storm',
      jurisdiction: 'Texas, US',
      urgency: 'urgent',
    });
    const srv = await startServer({ verinowEnv: {}, verinowStore });
    try {
      const res = await req(srv.base, 'POST', '/v1/donor/needs/' + needId + '/gifts', {
        body: { method: 'manual' },
      });
      assert.equal(res.status, 503);
      assert.equal(res.json.error, 'verinow_disabled');
    } finally {
      await srv.close();
    }
  });
});

describe('VeriNow API: relief applicant wallet session (no reviewer token)', () => {
  const walletToken = (byte) => 'vcs_' + byte.repeat(64);
  const sessionHeaders = (token) => ({ 'x-charity-session': '1' , authorization: 'Bearer ' + token });

  function needBody(applicantId, vendorAddr, listingExpiresAt) {
    return {
      applicantId,
      reliefCategory: 'linemen_power_restoration',
      incidentName: 'Hurricane Helene Grid Restoration',
      jurisdiction: 'Pinellas County, FL',
      item: 'Linemen crew 3-day transformer restoration',
      quantity: 1,
      unitPriceXrp: '100',
      amountUsd: '2500.00',
      vendorName: 'Southeast Line Crews LLC',
      vendorAddress: vendorAddr,
      description: 'Emergency distribution feeder restoration for shelter corridor.',
      listingExpiresAt,
      cancelAfterDays: 21,
    };
  }

  async function registerAndVerify(srv, address, { verify }) {
    const reg = await req(srv.base, 'POST', '/v1/verinow/applicants', {
      body: govApplicantPayload(address, { categories: ['linemen_power_restoration'] }),
    });
    assert.equal(reg.status, 201);
    const applicantId = reg.json.applicant.id;
    if (verify) {
      const ver = await req(srv.base, 'POST', '/v1/verinow/applicants/' + applicantId + '/verify', {
        token: REVIEWER_TOKEN,
        body: {
          decision: 'verify',
          publicRecord: { matchResult: 'matched' },
          officialEmail: { verified: true, method: 'challenge_response' },
          onboarding: { status: 'complete' },
        },
      });
      assert.equal(ver.status, 200);
    }
    return applicantId;
  }

  it('lets a verified relief applicant create and withdraw its own need with its wallet session, and rejects unverified or wrong-wallet sessions', async () => {
    const portalStore = createMemoryCharityPortalStore();
    const verinowStore = createMemoryVeriNowStore();
    const srv = await startServer({ portalStore, verinowStore });
    try {
      const govAddr = xrpl.Wallet.generate().address;
      const otherAddr = xrpl.Wallet.generate().address;
      const vendorAddr = xrpl.Wallet.generate().address;
      const listingExpiresAt = new Date(Date.now() + 30 * 86400 * 1000).toISOString();
      const expiresAt = new Date(Date.now() + 30 * 60 * 1000).toISOString();

      const applicantId = await registerAndVerify(srv, govAddr, { verify: true });
      const applicant = await verinowStore.getApplicant(applicantId);
      // The anchor application a verified relief applicant owns is kind 'verinow_relief'.
      const anchorId = applicant.applicationId || applicantId;

      const ownToken = walletToken('a');
      await portalStore.createSession({ tokenHash: sha256(ownToken), applicationId: anchorId, address: govAddr, expiresAt, authMethod: 'wallet' });

      const created = await req(srv.base, 'POST', '/v1/verinow/needs', {
        headers: sessionHeaders(ownToken),
        body: needBody(applicantId, vendorAddr, listingExpiresAt),
      });
      assert.equal(created.status, 201, JSON.stringify(created.json));
      const needId = created.json.need.id;
      assert.ok(needId);

      // Wrong wallet: a live wallet session for a different XRPL address.
      const otherToken = walletToken('b');
      await portalStore.createSession({ tokenHash: sha256(otherToken), applicationId: anchorId, address: otherAddr, expiresAt, authMethod: 'wallet' });
      const wrongCreate = await req(srv.base, 'POST', '/v1/verinow/needs', {
        headers: sessionHeaders(otherToken),
        body: needBody(applicantId, vendorAddr, listingExpiresAt),
      });
      assert.equal(wrongCreate.status, 403);
      assert.equal(wrongCreate.json.error, 'wrong_wallet');
      const wrongWithdraw = await req(srv.base, 'POST', '/v1/verinow/needs/' + needId + '/withdraw', {
        headers: sessionHeaders(otherToken),
      });
      assert.equal(wrongWithdraw.status, 403);
      assert.equal(wrongWithdraw.json.error, 'wrong_wallet');

      // Unknown session token.
      const unknown = await req(srv.base, 'POST', '/v1/verinow/needs/' + needId + '/withdraw', {
        headers: sessionHeaders(walletToken('c')),
      });
      assert.equal(unknown.status, 401);

      // Email sign-in session on the applicant wallet is not a wallet session.
      const emailToken = walletToken('d');
      await portalStore.createSession({ tokenHash: sha256(emailToken), applicationId: anchorId, address: govAddr, expiresAt, authMethod: 'email' });
      const emailWithdraw = await req(srv.base, 'POST', '/v1/verinow/needs/' + needId + '/withdraw', {
        headers: sessionHeaders(emailToken),
      });
      assert.equal(emailWithdraw.status, 403);
      assert.equal(emailWithdraw.json.error, 'wallet_signature_required');

      // Unverified applicant with its own wallet session still cannot list a need.
      const pendingAddr = xrpl.Wallet.generate().address;
      const pendingId = await registerAndVerify(srv, pendingAddr, { verify: false });
      const pendingToken = walletToken('e');
      await portalStore.createSession({ tokenHash: sha256(pendingToken), applicationId: pendingId, address: pendingAddr, expiresAt, authMethod: 'wallet' });
      const pendingCreate = await req(srv.base, 'POST', '/v1/verinow/needs', {
        headers: sessionHeaders(pendingToken),
        body: needBody(pendingId, vendorAddr, listingExpiresAt),
      });
      assert.equal(pendingCreate.status, 403);
      assert.equal(pendingCreate.json.error, 'applicant_not_verified');

      const withdrawn = await req(srv.base, 'POST', '/v1/verinow/needs/' + needId + '/withdraw', {
        headers: sessionHeaders(ownToken),
      });
      assert.equal(withdrawn.status, 200, JSON.stringify(withdrawn.json));
      assert.equal(withdrawn.json.need.id, needId);
    } finally {
      await srv.close();
    }
  });
});

describe('VeriNow relief needs on the shared zero-custody donor path', () => {
  const CONDITION = 'A0258020' + 'AB'.repeat(32) + '810120';

  async function verifiedReliefNeed(srv) {
    const govAddr = xrpl.Wallet.generate().address;
    const vendorAddr = xrpl.Wallet.generate().address;
    const reg = await req(srv.base, 'POST', '/v1/verinow/applicants', {
      body: govApplicantPayload(govAddr, { categories: ['linemen_power_restoration'] }),
    });
    assert.equal(reg.status, 201);
    const applicantId = reg.json.applicant.id;
    const ver = await req(srv.base, 'POST', '/v1/verinow/applicants/' + applicantId + '/verify', {
      token: REVIEWER_TOKEN,
      body: {
        decision: 'verify',
        publicRecord: { matchResult: 'matched' },
        officialEmail: { verified: true, method: 'challenge_response' },
        onboarding: { status: 'complete' },
      },
    });
    assert.equal(ver.status, 200, JSON.stringify(ver.json));
    const created = await req(srv.base, 'POST', '/v1/verinow/needs', {
      token: REVIEWER_TOKEN,
      body: {
        applicantId,
        reliefCategory: 'linemen_power_restoration',
        incidentName: 'Hurricane Helene Grid Restoration',
        jurisdiction: 'Pinellas County, FL',
        item: 'Linemen crew 3-day transformer restoration',
        quantity: 1,
        unitPriceXrp: '100',
        amountUsd: '2500.00',
        vendorName: 'Southeast Line Crews LLC',
        vendorAddress: vendorAddr,
        description: 'Emergency distribution feeder restoration for shelter corridor.',
        listingExpiresAt: new Date(Date.now() + 30 * 86400 * 1000).toISOString(),
        cancelAfterDays: 21,
      },
    });
    assert.equal(created.status, 201, JSON.stringify(created.json));
    return { needId: created.json.need.id, govAddr, applicantId };
  }

  it('lets a verified relief need enter POST /v1/donor/needs/:needId/gifts and reads the sealed applicant wallet', async () => {
    const verinowStore = createMemoryVeriNowStore();
    const srv = await startServer({ verinowStore });
    try {
      const { needId, govAddr, applicantId } = await verifiedReliefNeed(srv);
      const anchor = await verinowStore.getAnchorApplication(applicantId);
      assert.equal(anchor.kind, 'verinow_relief');
      assert.equal(anchor.private_nonce.length, 12);
      assert.equal(anchor.private_auth_tag.length, 16);
      assert.ok(!anchor.private_data.includes(Buffer.from(govAddr, 'utf8')), 'wallet is not stored in plaintext');

      const keys = await req(srv.base, 'GET', '/v1/custody/needs/' + needId + '/release-keys');
      assert.equal(keys.status, 200, JSON.stringify(keys.json));
      assert.equal(keys.json.signers.charity, govAddr);

      const gift = await req(srv.base, 'POST', '/v1/donor/needs/' + needId + '/gifts', {
        body: { method: 'manual', condition: CONDITION },
      });
      assert.notEqual(gift.status, 404, JSON.stringify(gift.json));
      assert.notEqual(gift.json.error, 'need_not_found');
      assert.notEqual(gift.json.error, 'charity_wallet_unavailable');
      // Past the need lookup and the wallet check: only the unregistered release keys pause giving.
      assert.equal(gift.status, 409, JSON.stringify(gift.json));
      assert.equal(gift.json.error, 'release_keys_not_registered');
    } finally {
      await srv.close();
    }
  });

  it('fails closed on that same shared gift route when VERINOW_TESTNET is unset', async () => {
    const verinowStore = createMemoryVeriNowStore();
    const open = await startServer({ verinowStore });
    let needId;
    try {
      ({ needId } = await verifiedReliefNeed(open));
    } finally {
      await open.close();
    }
    const closed = await startServer({ verinowStore, verinowEnv: {} });
    try {
      const gift = await req(closed.base, 'POST', '/v1/donor/needs/' + needId + '/gifts', {
        body: { method: 'manual', condition: CONDITION },
      });
      assert.equal(gift.status, 503);
      assert.equal(gift.json.error, 'verinow_disabled');
    } finally {
      await closed.close();
    }
  });

  it('fails closed on that same shared gift route on Mainnet', async () => {
    const { spawnSync } = require('node:child_process');
    const script = `
      const { createApiServer } = require(${JSON.stringify(path.join(__dirname, '..', 'src', 'api'))});
      const { createMemoryVeriNowStore } = require(${JSON.stringify(path.join(__dirname, '..', 'src', 'verinowStore'))});
      (async () => {
        const verinowStore = createMemoryVeriNowStore();
        const needId = require('node:crypto').randomUUID();
        await verinowStore.createReliefNeed({ needId, applicantId: require('node:crypto').randomUUID(), reliefCategory: 'emergency_supplies', incidentName: 'Storm', jurisdiction: 'Texas, US' });
        const server = createApiServer({ verinowEnv: { VERINOW_TESTNET: 'enabled' }, verinowStore, rateLimiter: null });
        await new Promise((r) => server.listen(0, '127.0.0.1', r));
        const res = await fetch('http://127.0.0.1:' + server.address().port + '/v1/donor/needs/' + needId + '/gifts', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ method: 'manual' }) });
        console.log(JSON.stringify({ status: res.status, body: await res.json() }));
        server.close();
      })().catch((e) => { console.error(e); process.exit(1); });
    `;
    const out = spawnSync(process.execPath, ['-e', script], { env: { ...process.env, NETWORK: 'mainnet', MAINNET_ENABLED: 'true' }, encoding: 'utf8' });
    assert.equal(out.status, 0, out.stderr);
    const result = JSON.parse(out.stdout.trim().split('\n').pop());
    assert.equal(result.status, 403, out.stdout);
    assert.equal(result.body.error, 'compliance_closed');
  });
});

describe('applications_kind_check survives migration re-runs once verinow_relief rows exist', () => {
  const migrations = path.join(__dirname, '..', 'migrations');
  const readMigration = (file) => fs.readFileSync(path.join(migrations, file), 'utf8');

  it('002 and 017 only rewrite applications_kind_check when verinow_relief is not already allowed', () => {
    for (const file of ['002_waitlist_applicant_kinds.sql', '017_medical_care_vouchers.sql']) {
      const sql = readMigration(file);
      const guard = sql.indexOf("position('verinow_relief' IN def) = 0");
      const drop = sql.indexOf('ALTER TABLE applications DROP CONSTRAINT IF EXISTS applications_kind_check');
      const endIf = sql.indexOf('END IF;', guard);
      assert.ok(guard > 0, file + ' guards the rewrite');
      assert.ok(drop > guard && drop < endIf, file + ' drops the constraint only inside the guard');
      assert.equal(sql.split('DROP CONSTRAINT IF EXISTS applications_kind_check').length - 1, 1, file + ' drops it once');
    }
    assert.match(readMigration('030_verinow_relief.sql'), /'verinow_relief'\)/);
  });
});

describe('VeriNow Xaman wallet sign-in', () => {
  const { createFakeXamanClient } = require('./helpers/xamanFake');
  const { createMemoryNonceStore } = require('../src/walletProofNonces');

  async function register(srv, wallet, { verify }) {
    const reg = await req(srv.base, 'POST', '/v1/verinow/applicants', {
      body: govApplicantPayload(wallet.classicAddress, { categories: ['linemen_power_restoration'] }),
    });
    assert.equal(reg.status, 201, JSON.stringify(reg.json));
    const applicantId = reg.json.applicant.id;
    if (verify) {
      const ver = await req(srv.base, 'POST', '/v1/verinow/applicants/' + applicantId + '/verify', {
        token: REVIEWER_TOKEN,
        body: {
          decision: 'verify',
          publicRecord: { matchResult: 'matched' },
          officialEmail: { verified: true, method: 'challenge_response' },
          onboarding: { status: 'complete' },
        },
      });
      assert.equal(ver.status, 200, JSON.stringify(ver.json));
    }
    return applicantId;
  }

  async function signIn(srv, xaman, wallet) {
    const start = await req(srv.base, 'POST', '/v1/verinow/auth/xaman/start', { body: {} });
    if (start.status !== 201) return { start };
    const pending = await req(srv.base, 'POST', '/v1/verinow/auth/xaman/' + start.json.requestId, {
      body: { requestSecret: start.json.requestSecret },
    });
    xaman.sign(xaman.last().uuid, wallet);
    const done = await req(srv.base, 'POST', '/v1/verinow/auth/xaman/' + start.json.requestId, {
      body: { requestSecret: start.json.requestSecret },
    });
    return { start, pending, done };
  }

  function needBody(applicantId, vendorAddr) {
    return {
      applicantId,
      reliefCategory: 'linemen_power_restoration',
      incidentName: 'Hurricane Helene Grid Restoration',
      jurisdiction: 'Pinellas County, FL',
      item: 'Linemen crew 3-day transformer restoration',
      quantity: 1,
      unitPriceXrp: '100',
      amountUsd: '2500.00',
      vendorName: 'Southeast Line Crews LLC',
      vendorAddress: vendorAddr,
      description: 'Emergency distribution feeder restoration for shelter corridor.',
      listingExpiresAt: new Date(Date.now() + 30 * 86400 * 1000).toISOString(),
      cancelAfterDays: 21,
    };
  }

  it('lets a verified relief applicant sign in with Xaman, then create and withdraw its own relief need', async () => {
    const xaman = createFakeXamanClient();
    const srv = await startServer({ xamanClient: xaman, walletProofNonces: createMemoryNonceStore() });
    try {
      const wallet = xrpl.Wallet.generate();
      const applicantId = await register(srv, wallet, { verify: true });
      const { start, pending, done } = await signIn(srv, xaman, wallet);
      assert.equal(start.status, 201, JSON.stringify(start.json));
      assert.match(start.json.requestSecret, /^[0-9a-f]{64}$/);
      assert.equal(pending.status, 202);
      assert.equal(done.status, 201, JSON.stringify(done.json));
      assert.equal(done.json.session.authMethod, 'wallet');
      assert.equal(done.json.session.address, wallet.classicAddress);
      assert.equal(done.json.applicant.id, applicantId);
      const token = done.json.session.token;
      const headers = { 'x-charity-session': '1' };

      const created = await req(srv.base, 'POST', '/v1/verinow/needs', {
        token,
        headers,
        body: needBody(applicantId, xrpl.Wallet.generate().address),
      });
      assert.equal(created.status, 201, JSON.stringify(created.json));
      const needId = created.json.need.id;

      const withdrawn = await req(srv.base, 'POST', '/v1/verinow/needs/' + needId + '/withdraw', { token, headers });
      assert.equal(withdrawn.status, 200, JSON.stringify(withdrawn.json));

      // The same session cannot be used on the charity-only portal.
      const charity = await req(srv.base, 'GET', '/v1/charity/session', { token });
      assert.equal(charity.status, 401, JSON.stringify(charity.json));

      const out = await req(srv.base, 'POST', '/v1/verinow/auth/logout', { token });
      assert.equal(out.status, 200);
      const after = await req(srv.base, 'POST', '/v1/verinow/needs', {
        token,
        headers,
        body: needBody(applicantId, xrpl.Wallet.generate().address),
      });
      assert.equal(after.status, 401);
    } finally {
      await srv.close();
    }
  });

  it('rejects an unverified relief applicant and a wallet that is not a VeriNow applicant', async () => {
    const xaman = createFakeXamanClient();
    const srv = await startServer({ xamanClient: xaman, walletProofNonces: createMemoryNonceStore() });
    try {
      const pendingWallet = xrpl.Wallet.generate();
      await register(srv, pendingWallet, { verify: false });
      const unverified = await signIn(srv, xaman, pendingWallet);
      assert.equal(unverified.done.status, 403, JSON.stringify(unverified.done.json));
      assert.equal(unverified.done.json.error, 'applicant_not_verified');
      assert.equal(unverified.done.json.session, undefined);

      const stranger = await signIn(srv, xaman, xrpl.Wallet.generate());
      assert.equal(stranger.done.status, 403, JSON.stringify(stranger.done.json));
      assert.equal(stranger.done.json.error, 'wallet_not_linked');
      assert.equal(stranger.done.json.session, undefined);
    } finally {
      await srv.close();
    }
  });

  it('fails closed on /v1/verinow/auth/* when VERINOW_TESTNET is unset', async () => {
    const srv = await startServer({ verinowEnv: {}, xamanClient: createFakeXamanClient(), walletProofNonces: createMemoryNonceStore() });
    try {
      for (const route of ['/v1/verinow/auth/xaman/start', '/v1/verinow/auth/xaman/' + randomUUID(), '/v1/verinow/auth/logout']) {
        const res = await req(srv.base, 'POST', route, { body: {} });
        assert.equal(res.status, 503, route);
        assert.equal(res.json.error, 'verinow_disabled', route);
      }
    } finally {
      await srv.close();
    }
  });

  it('fails closed on /v1/verinow/auth/* on Mainnet', async () => {
    const { spawnSync } = require('node:child_process');
    const apiPath = JSON.stringify(path.join(__dirname, '..', 'src', 'api'));
    const script = [
      "const { createApiServer } = require(" + apiPath + ");",
      "(async () => {",
      "  const server = createApiServer({ verinowEnv: { VERINOW_TESTNET: 'enabled' }, rateLimiter: null });",
      "  await new Promise((r) => server.listen(0, '127.0.0.1', r));",
      "  const base = 'http://127.0.0.1:' + server.address().port;",
      "  const out = [];",
      "  for (const route of ['/v1/verinow/auth/xaman/start', '/v1/verinow/auth/xaman/00000000-0000-4000-8000-000000000000', '/v1/verinow/auth/logout']) {",
      "    const res = await fetch(base + route, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });",
      "    out.push({ route, status: res.status, body: await res.json() });",
      "  }",
      "  console.log(JSON.stringify(out));",
      "  server.close();",
      "})().catch((e) => { console.error(e); process.exit(1); });",
    ].join('\n');
    const out = spawnSync(process.execPath, ['-e', script], { env: { ...process.env, NETWORK: 'mainnet', MAINNET_ENABLED: 'true' }, encoding: 'utf8' });
    assert.equal(out.status, 0, out.stderr);
    const result = JSON.parse(out.stdout.trim().split('\n').pop());
    for (const row of result) {
      assert.equal(row.status, 403, row.route + ' ' + out.stdout);
      assert.equal(row.body.error, 'compliance_closed', row.route);
    }
  });
});

describe('VeriNow migration 030 + Postgres store (when CHARITY_PORTAL_TEST_DATABASE_URL is set)', { skip: !PG_URL }, () => {
  const schema = 'verinow_test_' + randomUUID().replace(/-/g, '').slice(0, 12);
  let pool;

  before(async () => {
    const admin = new Pool({ connectionString: PG_URL, max: 1 });
    await admin.query('CREATE SCHEMA ' + schema);
    await admin.end();
    pool = new Pool({ connectionString: PG_URL, max: 3, options: '-c search_path=' + schema });
    await runMigrations({ pool, migrationsDirectory: MIGRATIONS_DIRECTORY, log: () => {} });
    // Idempotency: re-run all migrations including 030_verinow_relief.sql.
    await runMigrations({ pool, migrationsDirectory: MIGRATIONS_DIRECTORY, log: () => {} });
  });

  after(async () => {
    if (pool) await pool.end();
    const admin = new Pool({ connectionString: PG_URL, max: 1 });
    await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE');
    await admin.end();
  });

  it('persists verified applicant, anchor application, and crew_dispatch relief need linked to charity_needs', async () => {
    const store = createPgVeriNowStore({ pool });
    const { createPgCharityPortalStore } = require('../src/charityPortalStore');
    const portalStore = createPgCharityPortalStore({ pool });
    const nowMs = Date.parse('2026-12-25T15:00:00Z');
    const applicantId = randomUUID();
    const addr = xrpl.Wallet.generate().address;
    const vendorAddr = xrpl.Wallet.generate().address;

    const created = await store.createApplicant({
      id: applicantId,
      applicantType: 'state_emergency_agency',
      applicantKind: 'government',
      organizationName: 'Florida Division of Emergency Management',
      jurisdiction: 'Florida, US',
      xrplAddress: addr,
      status: 'pending',
      publicRecord: {
        source: 'state_emergency_management_directory',
        matchResult: 'matched',
        recordId: 'FL-DEM-2026',
        officialDomain: 'floridadisaster.gov',
      },
      officialEmail: {
        address: 'relief@floridadisaster.gov',
        verified: true,
        method: 'challenge_response',
        verifiedAt: new Date(nowMs).toISOString(),
      },
      onboarding: { status: 'complete' },
      sanctionsScreening: { result: 'clear', screenedAt: new Date(nowMs).toISOString() },
      allowedCategories: ['linemen_power_restoration', 'debris_removal'],
    }, nowMs);
    assert.equal(created.id, applicantId);
    assert.equal(created.applicantKind, 'government');

    const dup = await store.createApplicant({ ...created, id: randomUUID() }, nowMs);
    assert.equal(dup.conflict, 'applicant_address_taken');

    const anchorAppId = await store.ensureAnchorApplication(created, nowMs);
    assert.equal(anchorAppId, applicantId);

    const verified = await store.updateApplicant(applicantId, {
      status: 'verified',
      applicationId: anchorAppId,
      verifiedBy: 'reviewer-pg',
      verifiedAt: new Date(nowMs).toISOString(),
    }, nowMs);
    assert.equal(verified.status, 'verified');

    const needId = randomUUID();
    const need = await portalStore.createNeed({
      id: needId,
      applicationId: anchorAppId,
      item: 'Linemen crew storm deployment',
      quantity: 1,
      unitPriceDrops: '50000000',
      totalDrops: '50000000',
      amountUsdCents: 125000,
      currency: 'XRP',
      vendorName: 'Coastal Utility Crews LLC',
      vendorAddress: vendorAddr,
      description: 'Power restoration for regional emergency shelter.',
      listingExpiresAt: new Date(nowMs + 20 * 86400 * 1000).toISOString(),
      cancelAfterDays: 21,
      shippingTier: 'crew_dispatch',
      shippingCutoffSeconds: 14 * 86400,
    }, { account: addr, method: 'reviewer' }, { draft: false, nowMs });
    assert.equal(need.id, needId);
    assert.equal(need.shippingTier, 'crew_dispatch');

    const reliefNeed = await store.createReliefNeed({
      needId,
      applicantId,
      reliefCategory: 'linemen_power_restoration',
      incidentName: 'Tropical Storm Restoration',
      incidentCode: 'EM-2026-FL',
      jurisdiction: 'Lee County, FL',
      urgency: 'immediate',
    }, nowMs);
    assert.equal(reliefNeed.needId, needId);
    assert.equal(await store.isReliefNeed(needId), true);
    const listed = await store.listReliefNeeds({ reliefCategory: 'linemen_power_restoration' });
    assert.equal(listed.length, 1);
    assert.equal(listed[0].needId, needId);
  });
});

describe('VeriNow SQL migration 030 static checks', () => {
  it('exists, is idempotent, and never uses forbidden words', () => {
    const sql = fs.readFileSync(path.join(__dirname, '..', 'migrations', '030_verinow_relief.sql'), 'utf8');
    assert.match(sql, /CREATE TABLE IF NOT EXISTS verinow_applicants/);
    assert.match(sql, /CREATE TABLE IF NOT EXISTS verinow_relief_needs/);
    assert.match(sql, /REFERENCES charity_needs\(id\)/);
    assert.doesNotMatch(sql, new RegExp(['simul', 'ated'].join('') + '|' + ['proto', 'type'].join(''), 'i'));
    assert.ok(typeof xrpl.unixTimeToRippleTime === 'function');
  });
});
