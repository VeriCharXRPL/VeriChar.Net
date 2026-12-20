'use strict';

/**
 * Pre-audit hardening unit tests covering:
 * 1. Release-kit ciphertext-only backup bundle (Vector 2)
 * 2. Credential expiration vs CancelAfter boundary guard (Vector 5)
 * 3. 72-hour ship-at-the-buzzer shipment cutoff (Vector 4)
 * 4. Proof-of-delivery 6-char Crockford Base32 visual session code (Vector 8)
 * 5. Donor wallet reserve preflight check (Vector 7)
 * 6. Registry dataset row-count delta circuit breaker (Vector 10)
 * 7. In-app WebView detector & donate.html guard (Vector 3)
 */

const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');

const releaseKit = require('../src/releaseKit');
const {
  DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS,
  assertCancelAfterWithinCredentialExpiration,
} = require('../src/credentialLifecycle');
const {
  DELIVERY_START_BUFFER_SECONDS,
  SHIPMENT_CUTOFF_BUFFER_SECONDS,
  shipmentCutoffStatus,
  shipmentCutoffTooClose,
  deriveDeliveryVisualCode,
  verifyDeliveryVisualCode,
  presentEscrow,
} = require('../src/deliveryConfirmation');
const { createVendorPortalRoutes } = require('../src/vendorPortalApi');
const {
  evaluateDonorReservePreflight,
  checkDonorEscrowReserve,
} = require('../src/reserves');
const {
  DEFAULT_MAX_DROP_RATIO,
  checkDatasetRowCountDelta,
} = require('../src/ofacDatasetSync');
const { syncEoBmfRegistry } = require('../src/irsRegistry');

const SAMPLE_CONDITION = 'A0258020' + 'AB'.repeat(32) + '810120';
const SAMPLE_CONDITION_2 = 'A0258020' + 'CD'.repeat(32) + '810120';
const VENDOR_ADDR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const DONOR_ADDR = 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh';
const NEED_ID = '11111111-2222-4333-8444-555555555555';

describe('1. Release-kit ciphertext-only backup bundle', () => {
  it('builds a deterministic ciphertext-only backup with no plaintext secrets and round-trips cleanly', async () => {
    const vendorPair = await releaseKit.generatePartyKeyPair({ hybrid: true });
    const charityPair = await releaseKit.generatePartyKeyPair({ hybrid: true });
    const need = { id: NEED_ID, vendorAddress: VENDOR_ADDR, destinationTag: 1001, totalDrops: '5000000' };
    const kit = await releaseKit.createReleaseKit({
      need,
      keys: {
        vendor: { publicKeyJwk: vendorPair.publicKeyJwk, mlKemPublicKey: vendorPair.mlKemPublicKey },
        charity: { publicKeyJwk: charityPair.publicKeyJwk, mlKemPublicKey: charityPair.mlKemPublicKey },
      },
      requirePostQuantum: true,
    });

    const b1 = releaseKit.buildReleaseKitBackup(kit, { network: 'testnet' });
    const b2 = releaseKit.buildReleaseKitBackup(kit, { network: 'testnet' });
    assert.deepEqual(b1, b2);
    assert.equal(b1.format, releaseKit.BACKUP_FORMAT);
    assert.equal(b1.condition, kit.condition);
    assert.equal(b1.needId, NEED_ID);
    assert.equal(b1.destination, VENDOR_ADDR);
    assert.equal(b1.destinationTag, 1001);
    assert.equal(b1.amountDrops, '5000000');
    assert.equal(b1.oracleShares.length, 2);
    assert.match(releaseKit.backupFilenameForCondition(kit.condition), /^verichar-release-kit-backup-[0-9a-f]{16}.json$/);

    // Confirm serialized JSON contains no forbidden secret field names
    const serialized = JSON.stringify(b1);
    for (const forbidden of ['"preimage"', '"fulfillment"', '"sealingKey"', '"privateKeyJwk"', '"mlKemSeed"']) {
      assert.equal(serialized.includes(forbidden), false, `backup must not contain ${forbidden}`);
    }

    // Round-trip: charity re-locks from the backup and vendor recovers fulfillment from the backup
    const charityHalf = await releaseKit.relockCharityHalf({
      kit: b1,
      charityPrivateKeyJwk: charityPair.privateKeyJwk,
      vendorKey: { publicKeyJwk: vendorPair.publicKeyJwk, mlKemPublicKey: vendorPair.mlKemPublicKey },
    });
    const backupWithHalf = releaseKit.buildReleaseKitBackup({ ...b1, charityHalf }, { network: 'testnet' });
    const fulfillment = await releaseKit.recoverFulfillmentAsVendor({
      kit: backupWithHalf,
      charityHalf: backupWithHalf.charityHalf,
      vendorPrivateKeyJwk: vendorPair.privateKeyJwk,
      expectedBinding: {
        condition: b1.condition,
        needId: NEED_ID,
        destination: VENDOR_ADDR,
        destinationTag: 1001,
        amountDrops: '5000000',
      },
    });
    assert.equal(await releaseKit.fulfillmentMatchesCondition(fulfillment, b1.condition), true);
  });

  it('refuses any input containing plaintext secret fields', () => {
    assert.throws(
      () => releaseKit.buildReleaseKitBackup({ condition: SAMPLE_CONDITION, preimage: 'deadbeef' }),
      /release_kit_backup_contains_secret/
    );
    assert.throws(
      () => releaseKit.assertNoPlaintextSecrets({ nested: { privateKeyJwk: { d: 'secret' } } }),
      /release_kit_backup_contains_secret/
    );
  });
});

describe('2. Credential expiration vs CancelAfter guard', () => {
  const nowRipple = xrpl.unixTimeToRippleTime(Date.parse('2026-12-20T12:00:00.000Z'));
  const credExp = nowRipple + 31 * 86400; // 31 days out

  it('passes when credentialExpiration is absent', () => {
    const r = assertCancelAfterWithinCredentialExpiration({ cancelAfter: nowRipple + 10 * 86400, credentialExpiration: null });
    assert.equal(r.ok, true);
    assert.equal(r.checked, false);
  });

  it('passes below and on the exact expiration-minus-buffer boundary', () => {
    assert.equal(DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS, 24 * 3600);
    const below = assertCancelAfterWithinCredentialExpiration({
      cancelAfter: credExp - DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS - 60,
      credentialExpiration: credExp,
      nowRipple,
    });
    assert.equal(below.ok, true);
    assert.equal(below.checked, true);

    const exact = assertCancelAfterWithinCredentialExpiration({
      cancelAfter: credExp - DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS,
      credentialExpiration: credExp,
      nowRipple,
    });
    assert.equal(exact.ok, true);
  });

  it('rejects CancelAfter exceeding credential expiration minus buffer', () => {
    assert.throws(
      () => assertCancelAfterWithinCredentialExpiration({
        cancelAfter: credExp - DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS + 1,
        credentialExpiration: credExp,
        nowRipple,
      }),
      (err) => err.code === 'cancel_after_exceeds_credential_expiration'
    );
  });

  it('rejects an already-expired credential', () => {
    assert.throws(
      () => assertCancelAfterWithinCredentialExpiration({
        cancelAfter: nowRipple + 86400,
        credentialExpiration: nowRipple - 1,
        nowRipple,
      }),
      (err) => err.code === 'recipient_credential_expired'
    );
  });
});

describe('3. 72-hour ship-at-the-buzzer shipment cutoff', () => {
  const nowMs = Date.parse('2026-12-20T12:00:00.000Z');
  const nowRipple = xrpl.unixTimeToRippleTime(nowMs);

  it('enforces 72h shipment cutoff while keeping 15m delivery-start buffer intact', () => {
    assert.equal(DELIVERY_START_BUFFER_SECONDS, 15 * 60);
    assert.equal(SHIPMENT_CUTOFF_BUFFER_SECONDS, 72 * 3600);

    assert.equal(shipmentCutoffTooClose(nowRipple + SHIPMENT_CUTOFF_BUFFER_SECONDS, nowMs), true);
    assert.equal(shipmentCutoffTooClose(nowRipple + 3600, nowMs), true);
    assert.equal(shipmentCutoffTooClose(undefined, nowMs), true);

    const ok = shipmentCutoffStatus(nowRipple + SHIPMENT_CUTOFF_BUFFER_SECONDS + 1, nowMs);
    assert.equal(ok.blocked, false);
    assert.equal(ok.remainingSeconds, SHIPMENT_CUTOFF_BUFFER_SECONDS + 1);
  });

  it('returns 409 shipment_window_too_close on POST /v1/vendor/shipments/:escrowId inside 72h', async () => {
    const escrowId = '0f0f0f0f-0000-4000-8000-000000000001';
    let attached = false;
    const makeHandler = (cancelAfter) => createVendorPortalRoutes({
      sendJson: (res, status, body) => { res.status = status; res.body = body; },
      readBody: async () => ({ carrier: 'ups', trackingNumber: '1Z999AA10123456784' }),
      deliveryStore: {
        getEscrow: async () => ({ id: escrowId, needId: NEED_ID, destination: VENDOR_ADDR, status: 'funded', cancelAfter }),
      },
      vendorStore: {
        attachShipment: async (data) => {
          attached = true;
          return { shipment: { id: 's1', escrowId: data.escrowId, carrier: data.carrier, trackingLast4: '6784', status: 'label_created', createdAt: new Date(nowMs).toISOString(), updatedAt: new Date(nowMs).toISOString() } };
        },
      },
      portalStore: {},
      charityAuth: {},
      requireRoleSession: async () => ({ account: { address: VENDOR_ADDR } }),
      now: () => nowMs,
    });

    const blockedRes = {};
    await makeHandler(nowRipple + 48 * 3600)(
      { method: 'POST', headers: {} },
      blockedRes,
      new URL(`http://x/v1/vendor/shipments/${escrowId}`)
    );
    assert.equal(blockedRes.status, 409);
    assert.equal(blockedRes.body.error, 'shipment_window_too_close');
    assert.equal(blockedRes.body.cutoffSeconds, 72 * 3600);
    assert.equal(blockedRes.body.remainingSeconds, 48 * 3600);
    assert.equal(attached, false);

    const allowedRes = {};
    await makeHandler(nowRipple + 96 * 3600)(
      { method: 'POST', headers: {} },
      allowedRes,
      new URL(`http://x/v1/vendor/shipments/${escrowId}`)
    );
    assert.equal(allowedRes.status, 201);
    assert.equal(attached, true);
  });
});

describe('4. Proof-of-delivery 6-char Crockford Base32 visual code', () => {
  it('derives deterministic 6-char Crockford Base32 codes and rejects mismatches', () => {
    const c1 = deriveDeliveryVisualCode(SAMPLE_CONDITION);
    const c1Lower = deriveDeliveryVisualCode(SAMPLE_CONDITION.toLowerCase());
    const c2 = deriveDeliveryVisualCode(SAMPLE_CONDITION_2);
    assert.equal(c1, c1Lower);
    assert.match(c1, /^[0-9A-HJKMNP-TV-Z]{6}$/);
    assert.notEqual(c1, c2);

    assert.equal(verifyDeliveryVisualCode(SAMPLE_CONDITION, c1).valid, true);
    assert.equal(verifyDeliveryVisualCode(SAMPLE_CONDITION, c1.toLowerCase().slice(0, 3) + '-' + c1.slice(3)).valid, true);
    assert.equal(verifyDeliveryVisualCode(SAMPLE_CONDITION, '000000').valid, false);
    assert.equal(verifyDeliveryVisualCode(SAMPLE_CONDITION, 'SHORT').valid, false);
    assert.throws(() => deriveDeliveryVisualCode('not-a-condition'));
  });

  it('exposes visualCode on presentEscrow', () => {
    const view = presentEscrow({
      id: 'e1', needId: NEED_ID, owner: DONOR_ADDR, sequence: 1, destination: VENDOR_ADDR,
      destinationTag: 1001, amountDrops: '5000000', condition: SAMPLE_CONDITION,
      cancelAfter: xrpl.unixTimeToRippleTime(Date.parse('2026-12-30T00:00:00.000Z')),
      finishAfter: null, status: 'funded', createTxHash: 'A'.repeat(64), linkedAt: '2026-12-20T00:00:00.000Z',
    });
    assert.equal(view.visualCode, deriveDeliveryVisualCode(SAMPLE_CONDITION));
  });
});

describe('5. Donor wallet reserve preflight check', () => {
  it('evaluates sufficient balance vs reserve shortfall accurately', () => {
    // Base 1 XRP (1_000_000) + (2 existing + 1 new) * 0.2 XRP (600_000) + 5 XRP gift + 12 drops fee = 6_600_012 drops
    const ok = evaluateDonorReservePreflight({
      balanceDrops: '6600012',
      ownerCount: 2,
      baseReserveDrops: '1000000',
      ownerReserveDrops: '200000',
      escrowAmountDrops: '5000000',
      feeDrops: '12',
    });
    assert.equal(ok.sufficient, true);
    assert.equal(ok.shortfallDrops, '0');
    assert.equal(ok.warning, null);

    const low = evaluateDonorReservePreflight({
      balanceDrops: '6600011',
      ownerCount: 2,
      baseReserveDrops: '1000000',
      ownerReserveDrops: '200000',
      escrowAmountDrops: '5000000',
      feeDrops: '12',
    });
    assert.equal(low.sufficient, false);
    assert.equal(low.shortfallDrops, '1');
    assert.ok(typeof low.warning === 'string' && low.warning.includes('0.2 XRP'));
  });

  it('checkDonorEscrowReserve queries server_state and account_info', async () => {
    const mockClient = {
      request: async (req) => {
        if (req.command === 'server_state') {
          return { result: { state: { validated_ledger: { reserve_base: 1000000, reserve_inc: 200000 } } } };
        }
        if (req.command === 'account_info') {
          return { result: { account_data: { OwnerCount: 1, Balance: '2000000', Sequence: 5 } } };
        }
        throw new Error('unexpected command');
      },
    };
    const res = await checkDonorEscrowReserve(mockClient, { address: DONOR_ADDR, escrowAmountDrops: '5000000' });
    assert.equal(res.sufficient, false);
    assert.equal(res.requiredDrops, '6400012');
    assert.equal(res.shortfallDrops, '4400012');
  });
});

describe('6. Registry dataset row-count delta circuit breaker', () => {
  it('allows first-time loads, growth, and <=2% drops, and blocks >2% drops unless overridden', () => {
    assert.equal(DEFAULT_MAX_DROP_RATIO, 0.02);
    assert.equal(checkDatasetRowCountDelta({ dataset: 'pub78', previousCount: 0, nextCount: 500 }).ok, true);
    assert.equal(checkDatasetRowCountDelta({ dataset: 'pub78', previousCount: 1000, nextCount: 1050 }).ok, true);
    assert.equal(checkDatasetRowCountDelta({ dataset: 'pub78', previousCount: 1000, nextCount: 980 }).ok, true);

    assert.throws(
      () => checkDatasetRowCountDelta({ dataset: 'pub78', previousCount: 1000, nextCount: 979 }),
      (err) => err.code === 'dataset_row_drop_exceeds_threshold' && err.dataset === 'pub78' && err.previousCount === 1000 && err.nextCount === 979
    );

    const overridden = checkDatasetRowCountDelta({ dataset: 'pub78', previousCount: 1000, nextCount: 500, allowLargeDrop: true });
    assert.equal(overridden.ok, true);
    assert.equal(overridden.overridden, true);
  });

  it('rolls back EO BMF sync before COMMIT when new snapshot drops >2% from prior count', async () => {
    const queries = [];
    let countCall = 0;
    const client = {
      query: async (text) => {
        queries.push(text);
        if (text.includes('SELECT COUNT(*)')) {
          countCall += 1;
          // 1st call: previousCount before TRUNCATE (1000); 2nd call: new count (4)
          return { rows: [{ count: countCall === 1 ? '1000' : '4' }] };
        }
        return { rows: [] };
      },
      release: () => {},
    };
    const csv = 'EIN,NAME,STATE,SUBSECTION,DEDUCTIBILITY\n000000001,"Org 1",NY,03,1\n';
    await assert.rejects(
      syncEoBmfRegistry({
        pool: { connect: async () => client },
        fetchImpl: async () => ({ ok: true, status: 200, headers: new Headers(), body: (async function* () { yield Buffer.from(csv); })() }),
      }),
      (err) => err.code === 'dataset_row_drop_exceeds_threshold'
    );
    assert.equal(queries.includes('COMMIT'), false);
    assert.equal(queries.includes('ROLLBACK'), true);
  });
});

describe('7. In-app WebView detector & donate.html guard', () => {
  it('returns false for standard browsers and true for embedded in-app WebViews', () => {
    const standard = [
      '',
      null,
      'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1',
      'Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36',
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0',
    ];
    for (const ua of standard) {
      assert.equal(releaseKit.isEmbeddedInAppWebView(ua), false, `expected false for ${ua}`);
    }

    const webviews = [
      'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/22A3354 [FBAN/FBIOS;FBAV/480.0.0.47.108;]',
      'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/22A3354 Instagram 350.0.0.21.89',
      'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/22A3354 Twitter for iPhone',
      'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/22A3354 Safari Line/14.12.0',
      'Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/UQ1A; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/130.0.0.0 Mobile Safari/537.36',
    ];
    for (const ua of webviews) {
      assert.equal(releaseKit.isEmbeddedInAppWebView(ua), true, `expected true for ${ua}`);
    }
  });

  it('donate.html wires #webviewWarn to isEmbeddedInAppWebView', () => {
    const html = fs.readFileSync(path.join(__dirname, '..', '..', 'web', 'donate.html'), 'utf8');
    assert.match(html, /id="webviewWarn"/);
    assert.match(html, /isEmbeddedInAppWebView/);
  });
});
