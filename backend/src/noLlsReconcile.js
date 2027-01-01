'use strict';

/**
 * Finish started Xaman EscrowCreate reservations, even if the donor or company closes the page.
 *
 * If the signed blob was recorded and has no LastLedgerSequence, the proof rules in
 * escrowLedgerWait.js decide whether it landed or can no longer succeed.
 * If the signed blob was never recorded, the hold does not depend on Xaman. The reservation
 * is released only when the validated ledger close_time is strictly after the stored
 * CancelAfter, and only after trying to link a matching escrow that already landed.
 * account_tx or destination escrows may link a landed gift. They are never proof that it failed.
 */

const { verifySignedTxPayload } = require('./xamanSignIn');
const { prepareNoLls, judgeNoLastLedger, factsFromRecord, LedgerUnavailable } = require('./escrowLedgerWait');
const { escrowBelongsToRequest } = require('./donorGiftOwnership');
const { shippingSnapshotOf } = require('./shippingTiers');

const BATCH = 25;
const INTERVAL_MS = 30_000;

function createNoLlsReconciler({ donorStore, deliveryStore, ledger, xamanClient, loadNeed, linkFromLedger, now = Date.now }) {
  async function linkLanded(reqRecord, inspected) {
    if (!inspected || inspected.status !== 'ok') return 'pending';
    let originalEscrow = null;
    if (reqRecord.rolledOverFromEscrowId) {
      originalEscrow = await deliveryStore.getEscrow(reqRecord.rolledOverFromEscrowId);
      if (!originalEscrow) return 'pending';
      if (inspected.owner !== originalEscrow.owner) return 'pending';
    }
    if (reqRecord.donorAccount && inspected.owner !== reqRecord.donorAccount) return 'pending';
    const loaded = await loadNeed(reqRecord.needId);
    if (!loaded) return 'pending';
    const linked = await linkFromLedger(loaded, inspected.owner, inspected.sequence, {
      condition: reqRecord.condition,
      giftRequest: reqRecord,
      originalOwner: originalEscrow ? originalEscrow.owner : null,
      ...(originalEscrow ? { minCancelAfter: originalEscrow.cancelAfter } : {}),
      shipping: reqRecord.shippingTier && Number.isInteger(reqRecord.shippingCutoffSeconds)
        ? { shippingTier: reqRecord.shippingTier, shippingCutoffSeconds: reqRecord.shippingCutoffSeconds }
        : shippingSnapshotOf(loaded.need),
    });
    if (linked.status !== 201) {
      if (linked.body && linked.body.error === 'escrow_already_linked') {
        const existing = typeof deliveryStore.findEscrowByOwnerSequence === 'function'
          ? await deliveryStore.findEscrowByOwnerSequence(inspected.owner, inspected.sequence)
          : null;
        if (existing && existing.condition && reqRecord.condition && existing.condition.toUpperCase() === reqRecord.condition.toUpperCase()) {
          await donorStore.markLinked(reqRecord.id, { escrowId: existing.id, createTxHash: existing.createTxHash, donorAccount: inspected.owner }, now());
          return 'linked';
        }
      }
      if (linked.body && linked.body.error === 'escrow_cancel_after_passed' && linked.releaseReservation) {
        if (typeof donorStore.releaseReservation === 'function') await donorStore.releaseReservation(reqRecord.id, now());
        return 'released';
      }
      return 'pending';
    }
    const linkedNowMs = now();
    await donorStore.markLinked(reqRecord.id, { escrowId: linked.escrow.id, createTxHash: linked.escrow.createTxHash, donorAccount: inspected.owner }, linkedNowMs);
    if (reqRecord.rolledOverFromEscrowId) {
      await deliveryStore.logNeedEvent(reqRecord.needId, 'escrow_superseded_by_rollover', inspected.owner || 'donor', 'donor', {
        supersededEscrowId: reqRecord.rolledOverFromEscrowId,
        replacementEscrowId: linked.escrow.id,
        replacementGiftId: reqRecord.id,
      }, linkedNowMs);
    }
    return 'linked';
  }

  async function linkIfPresent(reqRecord) {
    if (reqRecord.signedTxHash && ledger && typeof ledger.inspectEscrowCreateTx === 'function') {
      const inspected = await ledger.inspectEscrowCreateTx(reqRecord.signedTxHash);
      if (inspected && inspected.status === 'ok') return linkLanded(reqRecord, inspected);
      if (inspected && inspected.status === 'failed') return null;
    }
    if (ledger && typeof ledger.listEscrowsTo === 'function' && reqRecord.destination) {
      const list = await ledger.listEscrowsTo(reqRecord.destination);
      const match = (list || []).find((e) => e && typeof e.condition === 'string' && e.condition.toUpperCase() === String(reqRecord.condition).toUpperCase());
      if (match) {
        return linkLanded(reqRecord, { status: 'ok', owner: match.owner, sequence: match.sequence, condition: match.condition, destination: match.destination, destinationTag: match.destinationTag });
      }
    }
    return null;
  }

  async function discover(reqRecord) {
    if (reqRecord.noLlsPending) return factsFromRecord(reqRecord);
    if (!xamanClient || !reqRecord.payloadUuid) return null;
    let payload;
    try {
      payload = await xamanClient.getPayload(reqRecord.payloadUuid);
    } catch {
      return null;
    }
    const found = verifySignedTxPayload(payload, {
      payloadUuid: reqRecord.payloadUuid,
      txType: 'EscrowCreate',
      expectedAccount: reqRecord.donorAccount || null,
      expiresAtMs: Date.parse(reqRecord.expiresAt),
      nowMs: now(),
    });
    if (found.error) return null;
    return prepareNoLls({ donorStore }, reqRecord, found);
  }

  async function unseenBlob(reqRecord) {
    const linked = await linkIfPresent(reqRecord);
    if (linked) return linked;
    if (!ledger || typeof ledger.validatedCloseTime !== 'function') return 'pending';
    const closeTime = await ledger.validatedCloseTime();
    // Strictly after stored CancelAfter: rippled rejects EscrowCreate with tecNO_PERMISSION
    // only when the parent close time is later than CancelAfter.
    if (Number.isSafeInteger(closeTime) && Number.isInteger(reqRecord.cancelAfter) && closeTime > reqRecord.cancelAfter) {
      const again = await linkIfPresent(reqRecord);
      if (again) return again;
      if (typeof donorStore.releaseReservation === 'function') await donorStore.releaseReservation(reqRecord.id, now());
      return 'released';
    }
    return 'pending';
  }

  async function reconcileOne(reqRecord) {
    let facts = null;
    try {
      facts = await discover(reqRecord);
    } catch {
      facts = reqRecord.noLlsPending ? factsFromRecord(reqRecord) : null;
    }
    if (!facts) {
      if (reqRecord.noLlsPending) facts = factsFromRecord(reqRecord);
      else return unseenBlob(reqRecord);
    }
    if (!facts) return unseenBlob(reqRecord);
    if (facts.startLedgerIndex == null) facts.startLedgerIndex = reqRecord.startLedgerIndex;
    const judged = await judgeNoLastLedger(ledger, facts);
    if (judged.kind === 'landed') return linkLanded(reqRecord, judged.inspected);
    if (judged.kind === 'failed') {
      if (judged.inspected && judged.inspected.status === 'failed') {
        const original = reqRecord.rolledOverFromEscrowId ? await deliveryStore.getEscrow(reqRecord.rolledOverFromEscrowId) : null;
        const originalKnown = !reqRecord.rolledOverFromEscrowId || Boolean(original && original.owner);
        if (!(originalKnown && escrowBelongsToRequest(judged.inspected, reqRecord, { originalOwner: original && original.owner }))) {
          return 'pending';
        }
      }
      if (typeof donorStore.releaseReservation === 'function') await donorStore.releaseReservation(reqRecord.id, now());
      return 'released';
    }
    return 'pending';
  }

  async function runOnce() {
    if (!donorStore || typeof donorStore.listNoLlsCandidates !== 'function') return { skipped: true };
    const run = async () => {
      const rows = await donorStore.listNoLlsCandidates(BATCH, now());
      const summary = { checked: rows.length, linked: 0, released: 0, pending: 0, skipped: 0 };
      for (const row of rows) {
        try {
          const result = await reconcileOne(row);
          if (summary[result] !== undefined) summary[result] += 1;
          else summary.skipped += 1;
        } catch (error) {
          if (!(error instanceof LedgerUnavailable)) {
            // One bad row must not stop the batch.
          }
          summary.pending += 1;
        } finally {
          if (typeof donorStore.markChecked === 'function') await donorStore.markChecked(row.id, now());
        }
      }
      return summary;
    };
    if (typeof donorStore.withReconcileLock === 'function') return donorStore.withReconcileLock(run);
    return run();
  }

  function schedule() {
    let running = false;
    const timer = setInterval(async () => {
      if (running) return;
      running = true;
      try {
        await runOnce();
      } catch {
        // The next interval tries again.
      } finally {
        running = false;
      }
    }, INTERVAL_MS);
    timer.unref();
    return timer;
  }

  return { runOnce, schedule };
}

module.exports = { createNoLlsReconciler, BATCH, INTERVAL_MS };
