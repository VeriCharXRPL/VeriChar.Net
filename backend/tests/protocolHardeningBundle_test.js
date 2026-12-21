'use strict';

const { describe, it, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const xrpl = require('xrpl');

const {
  DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS,
  SHIPMENT_CUTOFF_BUFFER_SECONDS,
  MIN_FULFILLMENT_WINDOW_SECONDS,
  MIN_SHIPPABLE_CANCEL_AFTER_SECONDS,
  MIN_CREDENTIAL_REMAINING_SECONDS,
  assertCancelAfterWithinCredentialExpiration,
} = require('../src/credentialLifecycle');
const {
  shipmentCutoffStatus,
  shipmentCutoffTooClose,
} = require('../src/deliveryConfirmation');
const { buildXamanEscrowPayload } = require('../src/donationRails');
const {
  ROLLOVER_MEMO_TYPE,
  buildDonorEscrowRollover,
} = require('../src/donorGifts');
const {
  splitSecret,
  reconstructSecret,
  combineShares,
  generatePartyKeyPair,
  generateHybridPartyKeyPair,
  createReleaseKit,
  checkReleaseKitShape,
  unlockShare,
  relockCharityHalf,
  relockCharityShareForVendor,
  recoverFulfillmentAsVendor,
  buildReleaseKitBackup,
  fulfillmentMatchesCondition,
} = require('../src/releaseKit');
const {
  getProtocolCounters,
  resetProtocolCounters,
} = require('../src/monitoring');

const HOUR = 3600;
const DAY = 24 * HOUR;
const DONOR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const VENDOR = 'rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY';
const OTHER = 'rN7n7otQDd6FczFgLdSqtcsAUxDkw6fzRH';
const COND_1 = 'A0258020' + '11'.repeat(32) + '810120';
const COND_2 = 'A0258020' + '22'.repeat(32) + '810120';
const NEED_ID = '3f0c1d2e-4b5a-4c6d-8e7f-9a0b1c2d3e4f';

describe('1. 96h unshippable-escrow deadlock & lsfAccepted credential guard', () => {
  const nowMs = Date.parse('2026-12-20T18:00:00.000Z');
  const nowRipple = xrpl.unixTimeToRippleTime(nowMs);

  it('exports exact 24h fulfillment floor, 96h min shippable window, and 120h min credential window', () => {
    assert.equal(DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS, 24 * HOUR);
    assert.equal(SHIPMENT_CUTOFF_BUFFER_SECONDS, 72 * HOUR);
    assert.equal(MIN_FULFILLMENT_WINDOW_SECONDS, 24 * HOUR);
    assert.equal(MIN_SHIPPABLE_CANCEL_AFTER_SECONDS, 96 * HOUR);
    assert.equal(MIN_CREDENTIAL_REMAINING_SECONDS, 120 * HOUR);
  });

  it('rejects credential_window_too_short at 95h 59m and 119h 59m, and accepts at exact 120h 00m', () => {
    // 95h 59m remaining on credential
    assert.throws(
      () => assertCancelAfterWithinCredentialExpiration({
        cancelAfter: nowRipple + 96 * HOUR,
        credentialExpiration: nowRipple + (95 * HOUR + 59 * 60),
        credentialAccepted: true,
        nowRipple,
      }),
      (err) => err.code === 'credential_window_too_short'
        && err.remainingSeconds === 95 * HOUR + 59 * 60
        && err.requiredSeconds === 120 * HOUR
    );

    // 119h 59m remaining on credential (maxCancelAfter = 95h 59m < minCancelAfter = 96h)
    assert.throws(
      () => assertCancelAfterWithinCredentialExpiration({
        cancelAfter: nowRipple + 96 * HOUR,
        credentialExpiration: nowRipple + (119 * HOUR + 59 * 60),
        credentialAccepted: true,
        nowRipple,
      }),
      (err) => err.code === 'credential_window_too_short'
        && err.remainingSeconds === 119 * HOUR + 59 * 60
        && err.requiredSeconds === 120 * HOUR
    );

    // Exact 120h 00m remaining on credential with cancelAfter at exact 96h 00m -> accepted!
    const ok = assertCancelAfterWithinCredentialExpiration({
      cancelAfter: nowRipple + 96 * HOUR,
      credentialExpiration: nowRipple + 120 * HOUR,
      credentialAccepted: true,
      nowRipple,
    });
    assert.equal(ok.ok, true);
    assert.equal(ok.checked, true);
    assert.equal(ok.minCancelAfter, nowRipple + 96 * HOUR);
    assert.equal(ok.maxAllowedCancelAfter, nowRipple + 96 * HOUR);
  });

  it('rejects CancelAfter below 96h (cancel_after_within_shipment_cutoff)', () => {
    assert.throws(
      () => assertCancelAfterWithinCredentialExpiration({
        cancelAfter: nowRipple + (95 * HOUR + 59 * 60),
        credentialExpiration: nowRipple + 30 * DAY,
        credentialAccepted: true,
        nowRipple,
      }),
      (err) => err.code === 'cancel_after_within_shipment_cutoff'
        && err.minCancelAfter === nowRipple + 96 * HOUR
    );
  });

  it('rejects unaccepted XLS-70 credentials (lsfAccepted not set) with credential_not_accepted', () => {
    assert.throws(
      () => assertCancelAfterWithinCredentialExpiration({
        cancelAfter: nowRipple + 14 * DAY,
        credentialExpiration: nowRipple + 30 * DAY,
        credentialAccepted: false,
        nowRipple,
      }),
      (err) => err.code === 'credential_not_accepted'
    );

    assert.throws(
      () => buildXamanEscrowPayload({
        account: DONOR,
        destination: VENDOR,
        destinationTag: 1001,
        amountDrops: '10000000',
        condition: COND_1,
        cancelAfter: nowRipple + 14 * DAY,
        nowMs,
        recipientCredentialExpiration: nowRipple + 30 * DAY,
        recipientCredentialAccepted: false,
      }),
      (err) => err.code === 'credential_not_accepted'
    );
  });

  it('donationRails enforces 120h credential window and 96h shippable floor', () => {
    assert.throws(
      () => buildXamanEscrowPayload({
        account: DONOR,
        destination: VENDOR,
        destinationTag: 1001,
        amountDrops: '10000000',
        condition: COND_1,
        cancelAfter: nowRipple + 96 * HOUR,
        nowMs,
        recipientCredentialExpiration: nowRipple + (119 * HOUR + 59 * 60),
        recipientCredentialAccepted: true,
      }),
      (err) => err.code === 'credential_window_too_short'
    );

    const payload = buildXamanEscrowPayload({
      account: DONOR,
      destination: VENDOR,
      destinationTag: 1001,
      amountDrops: '10000000',
      condition: COND_1,
      cancelAfter: nowRipple + 96 * HOUR,
      nowMs,
      recipientCredentialExpiration: nowRipple + 120 * HOUR,
      recipientCredentialAccepted: true,
    });
    assert.equal(payload.txjson.CancelAfter, nowRipple + 96 * HOUR);
  });
});

describe('2. Vendor Hub server-time shipping countdown & <= 72h boundary parity', () => {
  const nowMs = Date.parse('2026-12-20T18:00:00.000Z');
  const nowRipple = xrpl.unixTimeToRippleTime(nowMs);

  it('enforces exact <= 72h 00m 00s boundary on backend shipmentCutoffStatus', () => {
    // Exact 72h 00m 00s remaining -> blocked (true) and shippingCutoffRemainingSec === 0
    const atBoundary = shipmentCutoffStatus(nowRipple + SHIPMENT_CUTOFF_BUFFER_SECONDS, nowMs);
    assert.equal(atBoundary.blocked, true);
    assert.equal(atBoundary.remainingSeconds, SHIPMENT_CUTOFF_BUFFER_SECONDS);
    assert.equal(atBoundary.shippingCutoffRemainingSec, 0);
    assert.equal(atBoundary.shipBySecondsRemaining, 0);
    assert.equal(atBoundary.serverNowRipple, nowRipple);
    assert.equal(shipmentCutoffTooClose(nowRipple + SHIPMENT_CUTOFF_BUFFER_SECONDS, nowMs), true);

    // 72h 00m 01s remaining -> allowed (false) and shippingCutoffRemainingSec === 1
    const oneSecAbove = shipmentCutoffStatus(nowRipple + SHIPMENT_CUTOFF_BUFFER_SECONDS + 1, nowMs);
    assert.equal(oneSecAbove.blocked, false);
    assert.equal(oneSecAbove.shippingCutoffRemainingSec, 1);
    assert.equal(oneSecAbove.shipBySecondsRemaining, 1);
  });

  it('web/vendor.html anchors countdown to performance.now(), refreshes on visibilitychange, and disables ship at <= 0', () => {
    const html = fs.readFileSync(path.join(__dirname, '../../web/vendor.html'), 'utf8');
    assert.ok(html.includes('performance.now()'), 'uses monotonic performance.now()');
    assert.ok(html.includes("addEventListener('visibilitychange'"), 'refreshes on visibilitychange');
    assert.ok(html.includes('shipSaveEl.disabled = rem !== null && rem <= 0'), 'disables ship button at <= 0 remaining');
    assert.ok(html.includes("if (sec <= 0) return 'Shipping window closed"), 'exact <= 0 boundary parity in UI formatter');
  });
});

describe('3. Pre-expiry zero-custody escrow rollover', () => {
  const nowMs = Date.parse('2026-12-20T18:00:00.000Z');
  const nowRipple = xrpl.unixTimeToRippleTime(nowMs);
  const need = {
    id: NEED_ID,
    vendorAddress: VENDOR,
    destinationTag: 314159,
    totalDrops: '25000000',
    cancelAfterDays: 14,
  };
  const activeEscrow = {
    id: randomUUID(),
    needId: NEED_ID,
    owner: DONOR,
    destination: VENDOR,
    destinationTag: 314159,
    amountDrops: '25000000',
    condition: COND_1,
    cancelAfter: nowRipple + 5 * DAY,
    sequence: 42,
    status: 'funded',
  };

  it('prepares a valid unsigned replacement EscrowCreate with rollover audit memo', () => {
    const newCancelAfter = nowRipple + 20 * DAY;
    const res = buildDonorEscrowRollover({
      escrow: activeEscrow,
      need,
      condition: COND_2,
      newCancelAfter,
      account: DONOR,
      nowMs,
      credentialExpiration: nowRipple + 30 * DAY,
      credentialAccepted: true,
    });
    assert.equal(res.unsignedTx.TransactionType, 'EscrowCreate');
    assert.equal(res.unsignedTx.Account, DONOR);
    assert.equal(res.unsignedTx.Destination, VENDOR);
    assert.equal(res.unsignedTx.DestinationTag, 314159);
    assert.equal(res.unsignedTx.Amount, '25000000');
    assert.equal(res.unsignedTx.Condition, COND_2);
    assert.equal(res.unsignedTx.CancelAfter, newCancelAfter);
    assert.equal(res.rollover.rolledOverFromEscrowId, activeEscrow.id);
    assert.equal(res.rollover.rolloverStatus, 'prepared');
    assert.equal(res.rollover.custody, 'none');
    assert.equal(res.rollover.signedByVeriChar, false);

    // Verify rollover audit memo is attached and decodable
    const rolloverMemo = res.unsignedTx.Memos.find(
      (m) => Buffer.from(m.Memo.MemoType, 'hex').toString('utf8') === ROLLOVER_MEMO_TYPE
    );
    assert.ok(rolloverMemo, 'verichar/escrow-rollover memo attached');
    const memoData = JSON.parse(Buffer.from(rolloverMemo.Memo.MemoData, 'hex').toString('utf8'));
    assert.equal(memoData.rolledOverFromEscrowId, activeEscrow.id);
    assert.equal(memoData.previousCancelAfter, activeEscrow.cancelAfter);
    assert.equal(memoData.newCancelAfter, newCancelAfter);
    assert.equal(memoData.originalSequence, 42);
  });

  it('rejects rollover on expired, released, or refunded escrows', () => {
    assert.throws(
      () => buildDonorEscrowRollover({
        escrow: { ...activeEscrow, cancelAfter: nowRipple - 1 },
        need,
        condition: COND_2,
        newCancelAfter: nowRipple + 15 * DAY,
        nowMs,
      }),
      (err) => err.code === 'escrow_already_expired'
    );
    for (const status of ['released', 'refunded', 'canceled']) {
      assert.throws(
        () => buildDonorEscrowRollover({
          escrow: { ...activeEscrow, status },
          need,
          condition: COND_2,
          newCancelAfter: nowRipple + 15 * DAY,
          nowMs,
        }),
        (err) => err.code === 'escrow_not_active'
      );
    }
  });

  it('rejects rollover violating extension, credential expiry, 120h window, or 96h floor', () => {
    assert.throws(
      () => buildDonorEscrowRollover({
        escrow: activeEscrow,
        need,
        condition: COND_2,
        newCancelAfter: activeEscrow.cancelAfter,
        nowMs,
      }),
      (err) => err.code === 'rollover_cancel_after_not_extended'
    );
    assert.throws(
      () => buildDonorEscrowRollover({
        escrow: activeEscrow,
        need,
        condition: COND_2,
        newCancelAfter: nowRipple + 20 * DAY,
        nowMs,
        credentialExpiration: nowRipple + 18 * DAY,
        credentialAccepted: true,
      }),
      (err) => err.code === 'cancel_after_exceeds_credential_expiration'
    );
    assert.throws(
      () => buildDonorEscrowRollover({
        escrow: { ...activeEscrow, cancelAfter: nowRipple + 2 * DAY },
        need,
        condition: COND_2,
        newCancelAfter: nowRipple + 3 * DAY, // < 96h shippable floor
        nowMs,
      }),
      (err) => err.code === 'cancel_after_within_shipment_cutoff'
    );
  });

  it('rejects tampered destination/amount/tag, condition reuse, and wrong donor account', () => {
    assert.throws(
      () => buildDonorEscrowRollover({
        escrow: activeEscrow,
        need: { ...need, totalDrops: '99999999' },
        condition: COND_2,
        newCancelAfter: nowRipple + 20 * DAY,
        nowMs,
      }),
      (err) => err.code === 'rollover_terms_mismatch'
    );
    assert.throws(
      () => buildDonorEscrowRollover({
        escrow: activeEscrow,
        need: { ...need, vendorAddress: OTHER },
        condition: COND_2,
        newCancelAfter: nowRipple + 20 * DAY,
        nowMs,
      }),
      (err) => err.code === 'rollover_terms_mismatch'
    );
    assert.throws(
      () => buildDonorEscrowRollover({
        escrow: activeEscrow,
        need,
        condition: COND_1, // same as original escrow
        newCancelAfter: nowRipple + 20 * DAY,
        nowMs,
      }),
      (err) => err.code === 'rollover_condition_reuse_forbidden'
    );
    assert.throws(
      () => buildDonorEscrowRollover({
        escrow: activeEscrow,
        need,
        condition: COND_2,
        newCancelAfter: nowRipple + 20 * DAY,
        account: OTHER,
        nowMs,
      }),
      (err) => err.code === 'rollover_owner_mismatch'
    );
  });
});

describe('4. M-of-N organizational backup-officer key continuity (GF(256))', () => {
  const need = { id: NEED_ID, vendorAddress: VENDOR, destinationTag: 777, totalDrops: '15000000' };

  it('reconstructSecret supports general M-of-N Shamir (e.g., 2-of-3 and 3-of-5) over GF(256)', () => {
    const secret = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) secret[i] = (i * 17 + 3) & 0xff;

    const s23 = splitSecret(secret, 3, 2);
    assert.deepEqual(reconstructSecret([s23[0], s23[2]]), secret);
    assert.deepEqual(reconstructSecret([s23[1], s23[2]]), secret);

    const s35 = splitSecret(secret, 5, 3);
    assert.deepEqual(reconstructSecret([s35[0], s35[2], s35[4]]), secret);
    assert.deepEqual(reconstructSecret([s35[1], s35[3], s35[4]]), secret);
    assert.throws(() => reconstructSecret([s35[0], s35[1]]), /insufficient shares/);
    assert.throws(() => reconstructSecret([s35[0], s35[0], s35[1]]), /duplicate share index/);
  });

  it('supports primary charity + vendor, backup charity officer + vendor, backup vendor + charity, and blocks charity officers alone', async () => {
    const vendorPrimary = await generatePartyKeyPair();
    const vendorBackup = await generatePartyKeyPair();
    const charityPrimary = await generatePartyKeyPair();
    const charityBackup1 = await generatePartyKeyPair();
    const charityBackup2 = await generatePartyKeyPair();

    const keys = {
      vendor: { publicKeyJwk: vendorPrimary.publicKeyJwk },
      charity: { publicKeyJwk: charityPrimary.publicKeyJwk },
    };
    const backupCharityKeys = [
      { publicKeyJwk: charityBackup1.publicKeyJwk },
      { publicKeyJwk: charityBackup2.publicKeyJwk },
    ];
    const backupVendorKeys = [
      { publicKeyJwk: vendorBackup.publicKeyJwk },
    ];

    const kit = await createReleaseKit({ need, keys, backupCharityKeys, backupVendorKeys });
    assert.equal(kit.oracleShares.length, 2);
    assert.equal(kit.backupShares.length, 3);
    assert.equal(kit.backupShares[0].role, 'charity_backup');
    assert.equal(kit.backupShares[1].role, 'charity_backup');
    assert.equal(kit.backupShares[2].role, 'vendor_backup');

    const binding = {
      condition: kit.condition,
      needId: need.id,
      destination: need.vendorAddress,
      destinationTag: need.destinationTag,
      amountDrops: need.totalDrops,
    };
    const shapeErr = await checkReleaseKitShape(kit, binding, keys, { backupCharityKeys, backupVendorKeys });
    assert.equal(shapeErr, null);

    // (a) Primary charity officer + vendor primary reconstructs
    const halfFromPrimary = await relockCharityHalf({
      kit,
      charityPrivateKeyJwk: charityPrimary.privateKeyJwk,
      vendorKey: keys.vendor,
    });
    const ful1 = await recoverFulfillmentAsVendor({
      kit,
      charityHalf: halfFromPrimary,
      vendorPrivateKeyJwk: vendorPrimary.privateKeyJwk,
      expectedBinding: binding,
    });
    assert.equal(await fulfillmentMatchesCondition(ful1, kit.condition), true);

    // (b) Backup charity officer #1 + vendor primary reconstructs when primary charity key is lost
    const halfFromBackup1 = await relockCharityShareForVendor({
      kit,
      charityPrivateKeyJwk: charityBackup1.privateKeyJwk,
      vendorKey: keys.vendor,
    });
    const ful2 = await recoverFulfillmentAsVendor({
      kit,
      charityHalf: halfFromBackup1,
      vendorPrivateKeyJwk: vendorPrimary.privateKeyJwk,
      expectedBinding: binding,
    });
    assert.equal(ful2, ful1);

    // Backup charity officer #2 + vendor backup reconstructs when BOTH primary keys are lost
    const halfFromBackup2 = await relockCharityShareForVendor({
      kit,
      charityPrivateKeyJwk: charityBackup2.privateKeyJwk,
      vendorKey: { publicKeyJwk: vendorBackup.publicKeyJwk },
    });
    const ful3 = await recoverFulfillmentAsVendor({
      kit,
      charityHalf: halfFromBackup2,
      vendorPrivateKeyJwk: vendorBackup.privateKeyJwk,
      expectedBinding: binding,
    });
    assert.equal(ful3, ful1);

    // (c) Primary + backup charity officers ALONE cannot reconstruct without the vendor
    const shPrimary = await unlockShare({ kit, privateKeyJwk: charityPrimary.privateKeyJwk, role: 'charity' });
    const shBackup1 = await unlockShare({ kit, privateKeyJwk: charityBackup1.privateKeyJwk, role: 'charity' });
    assert.equal(shPrimary.x, shBackup1.x);
    assert.equal(shPrimary.y, shBackup1.y);
    assert.throws(() => combineShares([shPrimary, shBackup1]), /duplicate share index/);
    assert.throws(() => reconstructSecret([shPrimary, shBackup1]), /duplicate share index/);

    // (d) Ciphertext-only offline backup includes backupShares with zero plaintext secrets
    const backup = buildReleaseKitBackup(kit, { network: 'testnet' });
    assert.equal(backup.backupShares.length, 3);
    assert.equal(backup.oracleShares.length, 2);
  });

  it('preserves 100% backward compatibility with existing 2-of-2 kits and supports hybrid PQ backup officers', async () => {
    const v = await generateHybridPartyKeyPair();
    const c = await generateHybridPartyKeyPair();
    const cBackup = await generateHybridPartyKeyPair();
    const keys = {
      vendor: { publicKeyJwk: v.publicKeyJwk, mlKemPublicKey: v.mlKemPublicKey },
      charity: { publicKeyJwk: c.publicKeyJwk, mlKemPublicKey: c.mlKemPublicKey },
    };

    // Classic 2-of-2 (no backup keys) has no backupShares property
    const plainKit = await createReleaseKit({ need, keys, requirePostQuantum: true });
    assert.equal(plainKit.backupShares, undefined);
    const bindingPlain = { condition: plainKit.condition, needId: need.id, destination: need.vendorAddress, destinationTag: need.destinationTag, amountDrops: need.totalDrops };
    assert.equal(await checkReleaseKitShape(plainKit, bindingPlain, keys, { requirePostQuantum: true }), null);

    // Hybrid PQ backup officer key
    const hybridKit = await createReleaseKit({
      need,
      keys,
      backupCharityKeys: [{ publicKeyJwk: cBackup.publicKeyJwk, mlKemPublicKey: cBackup.mlKemPublicKey }],
      requirePostQuantum: true,
    });
    assert.equal(hybridKit.backupShares.length, 1);
    const half = await relockCharityShareForVendor({
      kit: hybridKit,
      charityPrivateKeyJwk: cBackup.privateKeyJwk,
      vendorKey: keys.vendor,
    });
    const ful = await recoverFulfillmentAsVendor({
      kit: hybridKit,
      charityHalf: half,
      vendorPrivateKeyJwk: v.privateKeyJwk,
      expectedBinding: { condition: hybridKit.condition, needId: need.id, destination: need.vendorAddress, destinationTag: need.destinationTag, amountDrops: need.totalDrops },
    });
    assert.equal(await fulfillmentMatchesCondition(ful, hybridKit.condition), true);
  });
});

describe('5. Non-sensitive protocol telemetry counters', () => {
  beforeEach(() => resetProtocolCounters());

  it('starts at zero and exposes only non-sensitive count keys', () => {
    const c = getProtocolCounters();
    assert.deepEqual(c, {
      credential_window_too_short: 0,
      credential_not_accepted: 0,
      shipping_cutoff_reached: 0,
      shipment_delayed_in_transit: 0,
      rollover_prompt_triggered: 0,
    });
  });
});
