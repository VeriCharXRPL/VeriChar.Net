'use strict';

const { createHash, randomUUID } = require('node:crypto');
const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  APPLICATION_KINDS,
  VENDOR_TIERS,
  decryptPrivateData,
  validateApplication,
} = require('../src/applicationData');
const {
  CURRENT_STAGE,
  PUBLIC_ROADMAP_STAGES,
  STAGES,
  TRACKS,
  buildMilestoneUpdate,
  listMilestones,
} = require('../src/waitlistUpdates');
const { createApiServer } = require('../src/api');
const backend = require('../src');

const reviewerToken = 'reviewer-waitlist-token-0123456789ab';
const tenantToken = 'tenant-waitlist-token-0123456789abcdef';
const encryptionKey = Buffer.alloc(32, 5);

function tokenRecord(token, tenantId, scopes) {
  return {
    keyHash: createHash('sha256').update(token).digest('hex'),
    tenantId,
    scopes,
  };
}

function validCharity(overrides = {}) {
  return {
    privacyConsent: true,
    kind: 'charity',
    organizationName: 'Community Aid',
    contactName: 'A. Contact',
    contactEmail: 'contact@example.org',
    taxId: '12-3456789',
    publicListing: true,
    publicSummary: 'Local community support.',
    ...overrides,
  };
}

describe('early-access waitlist data and templates', () => {
  it('keeps charity, vendor, and enterprise validations intact and adds donor', () => {
    assert.deepEqual([...APPLICATION_KINDS].sort(), [
      'charity',
      'donor',
      'enterprise',
      'vendor',
    ]);
    assert.deepEqual([...VENDOR_TIERS].sort(), [
      'oracle_integrated',
      'proof_of_delivery',
    ]);

    const charity = validateApplication(validCharity());
    assert.equal(charity.kind, 'charity');
    assert.deepEqual(charity.privateData, {
      organizationName: 'Community Aid',
      contactName: 'A. Contact',
      contactEmail: 'contact@example.org',
      website: '',
      taxId: '123456789',
      xrplAccount: null,
      publicSummary: 'Local community support.',
    });
    assert.equal('vendorTier' in charity.privateData, false);

    const vendor = validateApplication({
      privacyConsent: true,
      kind: 'vendor',
      organizationName: 'Supply Co.',
      contactName: 'A. Contact',
      contactEmail: 'vendor@example.org',
    });
    assert.equal(vendor.kind, 'vendor');
    assert.equal(vendor.privateData.vendorTier, null);
    assert.equal(vendor.privateData.taxId, '');

    const enterprise = validateApplication({
      privacyConsent: true,
      kind: 'enterprise',
      organizationName: 'Northwind Corp',
      contactName: 'C. Officer',
      contactEmail: 'csr@example.com',
    });
    assert.equal(enterprise.kind, 'enterprise');
    assert.equal('vendorTier' in enterprise.privateData, false);
  });

  it('accepts optional vendor tiers and rejects them on other tracks', () => {
    const integrated = validateApplication({
      privacyConsent: true,
      kind: 'vendor',
      organizationName: 'Oracle Vendor',
      contactName: 'A. Contact',
      contactEmail: 'vendor@example.org',
      vendorTier: 'oracle_integrated',
    });
    assert.equal(integrated.privateData.vendorTier, 'oracle_integrated');

    const proof = validateApplication({
      privacyConsent: true,
      kind: 'vendor',
      organizationName: 'Delivery Co.',
      contactName: 'A. Contact',
      contactEmail: 'vendor@example.org',
      vendorTier: 'proof_of_delivery',
    });
    assert.equal(proof.privateData.vendorTier, 'proof_of_delivery');

    assert.throws(() => validateApplication({
      privacyConsent: true,
      kind: 'vendor',
      organizationName: 'Supply Co.',
      contactName: 'A. Contact',
      contactEmail: 'vendor@example.org',
      vendorTier: 'unverified_promise',
    }), /invalid_vendor_tier/);

    assert.throws(() => validateApplication({
      ...validCharity(),
      vendorTier: 'proof_of_delivery',
    }), /invalid_vendor_tier/);
  });

  it('requires only contact name, email, and privacy consent for donors', () => {
    const donor = validateApplication({
      privacyConsent: true,
      kind: 'donor',
      contactName: 'Jordan Donor',
      contactEmail: 'jordan@example.org',
    });
    assert.equal(donor.kind, 'donor');
    assert.equal(donor.privateData.organizationName, '');
    assert.equal(donor.privateData.contactName, 'Jordan Donor');
    assert.equal(donor.privateData.contactEmail, 'jordan@example.org');
    assert.equal(donor.privateData.taxId, '');
    assert.equal(donor.publicListing, false);

    const named = validateApplication({
      privacyConsent: true,
      kind: 'donor',
      organizationName: 'The Donor Family',
      contactName: 'Jordan Donor',
      contactEmail: 'jordan@example.org',
    });
    assert.equal(named.privateData.organizationName, 'The Donor Family');

    assert.throws(() => validateApplication({
      kind: 'donor',
      contactName: 'Jordan Donor',
      contactEmail: 'jordan@example.org',
    }), /invalid_privacy_consent/);
    assert.throws(() => validateApplication({
      privacyConsent: true,
      kind: 'donor',
      contactEmail: 'jordan@example.org',
    }), /invalid_contact_name/);
    assert.throws(() => validateApplication({
      privacyConsent: true,
      kind: 'donor',
      contactName: 'Jordan Donor',
    }), /invalid_contact_email/);
    assert.throws(() => validateApplication({
      privacyConsent: true,
      kind: 'donor',
      contactName: 'Jordan Donor',
      contactEmail: 'jordan@example.org',
      publicListing: true,
    }), /invalid_public_listing/);
  });

  it('builds honest customized milestone templates for every track and stage', () => {
    assert.equal(CURRENT_STAGE, 'testnet_verified');
    assert.deepEqual(TRACKS, ['charity', 'vendor', 'enterprise', 'donor']);
    assert.deepEqual(STAGES, [
      'testnet_verified',
      'oracle_pilot',
      'pre_launch',
      'mainnet_ready',
    ]);
    assert.equal(
      PUBLIC_ROADMAP_STAGES.find((stage) => stage.status === 'current').id,
      'testnet_verified'
    );

    for (const track of TRACKS) {
      for (const stage of STAGES) {
        const preview = buildMilestoneUpdate({
          track,
          stage,
          applicant: {
            contactName: 'Alex',
            organizationName: track === 'donor' ? '' : 'Example Org',
            vendorTier: track === 'vendor' ? 'proof_of_delivery' : undefined,
          },
        });
        assert.equal(preview.track, track);
        assert.equal(preview.stage, stage);
        assert.equal(preview.delivery, 'preview_only');
        assert.match(preview.subject, /waitlist/i);
        assert.match(preview.body, /Hello Alex,/);
        assert.match(preview.body, /not live|not current|has not happened|Testnet/i);
        assert.match(preview.body, /not a solicitation|IRS determination|tax receipt/i);
        assert.doesNotMatch(preview.body, /donations are now live/i);
        assert.doesNotMatch(preview.body, /IRS[- ]certified/i);
        if (stage === CURRENT_STAGE) {
          assert.match(preview.body, /the current public stage/);
        } else {
          assert.match(preview.body, /not the current public stage/);
        }
        if (track === 'vendor') {
          assert.match(preview.body, /proof-of-delivery/);
        }
      }
    }

    const integrated = buildMilestoneUpdate({
      track: 'vendor',
      stage: 'oracle_pilot',
      applicant: { vendorTier: 'oracle_integrated' },
    });
    assert.match(integrated.body, /oracle-integrated/);
    assert.doesNotMatch(integrated.body, /You selected the proof-of-delivery/);

    assert.throws(() => buildMilestoneUpdate({ track: 'unknown' }), /invalid_track/);
    assert.throws(
      () => buildMilestoneUpdate({ track: 'donor', stage: 'already_live' }),
      /invalid_stage/
    );
  });

  it('exports public roadmap metadata without claiming giving is live', () => {
    const milestones = listMilestones();
    assert.equal(milestones.currentStage, 'testnet_verified');
    assert.equal(milestones.network, 'testnet');
    assert.equal(milestones.givingLive, false);
    assert.deepEqual(
      Object.keys(milestones.tracks).sort(),
      ['charity', 'donor', 'enterprise', 'vendor']
    );
    assert.equal(milestones.tracks.enterprise.label, 'Corporations');
    assert.equal(milestones.stages.length, 4);
    assert.equal(backend.waitlistUpdates.CURRENT_STAGE, 'testnet_verified');
  });
});

describe('early-access waitlist API', () => {
  let server;
  let baseUrl;
  const stored = new Map();

  before(async () => {
    server = createApiServer({
      tokenRecords: [
        tokenRecord(reviewerToken, 'reviewer-1', ['applications:review']),
        tokenRecord(tenantToken, 'tenant-1', ['tenant:read', 'ledger:read']),
      ],
      corsOrigins: ['https://verichar.net'],
      applicationDataKey: encryptionKey.toString('hex'),
      verifyApplication: async () => true,
      applicationStore: {
        create: async (application, encryptedPrivateData) => {
          const record = {
            id: application.id,
            kind: application.kind,
            public_name: application.publicName,
            public_summary: application.publicSummary,
            xrpl_account: application.xrplAccount,
            public_listing: application.publicListing,
            private_data: encryptedPrivateData.data,
            private_nonce: encryptedPrivateData.nonce,
            private_auth_tag: encryptedPrivateData.authTag,
            status: 'submitted',
            created_at: '2026-11-30T00:00:00.000Z',
            updated_at: '2026-11-30T00:00:00.000Z',
          };
          stored.set(application.id, record);
          return {
            id: record.id,
            kind: record.kind,
            public_name: record.public_name,
            status: record.status,
            created_at: record.created_at,
          };
        },
        listPublicCharities: async () => [],
        listForReview: async () => [...stored.values()],
        getForReview: async (id) => stored.get(id) || null,
        getIrsEoBmfRecordByEin: async () => {
          throw new Error('IRS lookup should not run for waitlist preview tests');
        },
        review: async () => {
          throw new Error('review should not run for waitlist preview tests');
        },
      },
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  after(async () => {
    await new Promise((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
    });
  });

  it('serves public waitlist milestones without authentication', async () => {
    const response = await fetch(`${baseUrl}/v1/waitlist/milestones`, {
      headers: { origin: 'https://verichar.net' },
    });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('access-control-allow-origin'), 'https://verichar.net');
    const body = await response.json();
    assert.equal(body.currentStage, 'testnet_verified');
    assert.equal(body.givingLive, false);
    assert.equal(body.tracks.charity.milestones.length, 4);
    assert.equal(body.tracks.vendor.label, 'Vendors');
    assert.equal(body.tracks.enterprise.label, 'Corporations');
    assert.equal(body.tracks.donor.label, 'Donors');
  });

  it('rejects non-GET methods on the public milestones route', async () => {
    const response = await fetch(`${baseUrl}/v1/waitlist/milestones`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    });
    assert.equal(response.status, 405);
    assert.deepEqual(await response.json(), { error: 'method_not_allowed' });
  });

  it('accepts all four waitlist tracks through the existing applications route', async () => {
    const payloads = [
      validCharity(),
      {
        privacyConsent: true,
        kind: 'vendor',
        organizationName: 'Supply Co.',
        contactName: 'A. Contact',
        contactEmail: 'vendor@example.org',
        vendorTier: 'oracle_integrated',
      },
      {
        privacyConsent: true,
        kind: 'enterprise',
        organizationName: 'Northwind Corp',
        contactName: 'C. Officer',
        contactEmail: 'csr@example.com',
      },
      {
        privacyConsent: true,
        kind: 'donor',
        contactName: 'Jordan Donor',
        contactEmail: 'jordan@example.org',
      },
    ];

    for (const payload of payloads) {
      const response = await fetch(`${baseUrl}/v1/applications`, {
        method: 'POST',
        headers: {
          origin: 'https://verichar.net',
          'content-type': 'application/json',
        },
        body: JSON.stringify({ ...payload, challengeToken: 'valid-test-token' }),
      });
      assert.equal(response.status, 201, payload.kind);
      const result = await response.json();
      assert.equal(result.application.kind, payload.kind);
      assert.equal(result.application.status, 'submitted');
    }

    const donor = [...stored.values()].find((application) => application.kind === 'donor');
    assert.deepEqual(decryptPrivateData(donor, encryptionKey), {
      organizationName: '',
      contactName: 'Jordan Donor',
      contactEmail: 'jordan@example.org',
      website: '',
      taxId: '',
      xrplAccount: null,
      publicSummary: '',
    });

    const vendor = [...stored.values()].find((application) => application.kind === 'vendor');
    assert.equal(decryptPrivateData(vendor, encryptionKey).vendorTier, 'oracle_integrated');
  });

  it('requires applications:review to preview a customized waitlist update', async () => {
    const donor = [...stored.values()].find((application) => application.kind === 'donor');
    const url = `${baseUrl}/v1/reviewer/applications/${donor.id}/update-preview`;

    const missing = await fetch(url);
    assert.equal(missing.status, 401);

    const denied = await fetch(url, {
      headers: { authorization: `Bearer ${tenantToken}` },
    });
    assert.equal(denied.status, 403);
    assert.deepEqual(await denied.json(), { error: 'insufficient_scope' });

    const authorized = await fetch(url, {
      headers: { authorization: `Bearer ${reviewerToken}` },
    });
    assert.equal(authorized.status, 200);
    const preview = await authorized.json();
    assert.equal(preview.applicationId, donor.id);
    assert.equal(preview.track, 'donor');
    assert.equal(preview.stage, 'testnet_verified');
    assert.equal(preview.currentStage, 'testnet_verified');
    assert.equal(preview.delivery, 'preview_only');
    assert.match(preview.subject, /donor waitlist/i);
    assert.match(preview.body, /Hello Jordan Donor,/);
    assert.match(preview.body, /No real donations are being accepted/);
    assert.doesNotMatch(preview.body, /donations are now live/i);
  });

  it('returns a requested stage preview and rejects unknown stages or applications', async () => {
    const vendor = [...stored.values()].find((application) => application.kind === 'vendor');
    const ok = await fetch(
      `${baseUrl}/v1/reviewer/applications/${vendor.id}/update-preview?stage=oracle_pilot`,
      { headers: { authorization: `Bearer ${reviewerToken}` } }
    );
    assert.equal(ok.status, 200);
    const preview = await ok.json();
    assert.equal(preview.stage, 'oracle_pilot');
    assert.equal(preview.track, 'vendor');
    assert.match(preview.body, /oracle-integrated/);
    assert.match(preview.body, /not the current public stage/);

    const invalid = await fetch(
      `${baseUrl}/v1/reviewer/applications/${vendor.id}/update-preview?stage=already_live`,
      { headers: { authorization: `Bearer ${reviewerToken}` } }
    );
    assert.equal(invalid.status, 400);
    assert.deepEqual(await invalid.json(), { error: 'invalid_stage' });

    const missing = await fetch(
      `${baseUrl}/v1/reviewer/applications/${randomUUID()}/update-preview`,
      { headers: { authorization: `Bearer ${reviewerToken}` } }
    );
    assert.equal(missing.status, 404);
    assert.deepEqual(await missing.json(), { error: 'application_not_found' });
  });

  it('keeps closed product doors, Mainnet, and credential POST behavior intact', async () => {
    const doors = [
      ['/v1/donations', 'acceptDonation'],
      ['/v1/receipts', 'issueTaxReceipt'],
      ['/v1/charities/example/verify', 'markCharityVerified'],
      ['/v1/networks/testnet/transactions', 'submitLedgerTransaction'],
    ];
    for (const [path, action] of doors) {
      const response = await fetch(`${baseUrl}${path}`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${tenantToken}`,
          'content-type': 'application/json',
        },
        body: '{}',
      });
      assert.equal(response.status, 403, path);
      assert.deepEqual(await response.json(), { error: 'compliance_closed', action });
    }

    const mainnet = await fetch(`${baseUrl}/v1/networks/mainnet/accounts/r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59`, {
      headers: { authorization: `Bearer ${tenantToken}` },
    });
    assert.equal(mainnet.status, 404);
    assert.deepEqual(await mainnet.json(), { error: 'network_unavailable' });

    const credentials = await fetch(`${baseUrl}/v1/networks/testnet/credentials`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${tenantToken}`,
        'content-type': 'application/json',
      },
      body: '{}',
    });
    assert.equal(credentials.status, 405);
    assert.deepEqual(await credentials.json(), { error: 'method_not_allowed' });
  });
});
