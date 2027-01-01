'use strict';

/**
 * Finish signed Xaman EscrowCreate reservations whose blob has no LastLedgerSequence,
 * even if the donor or company closes the page.
 *
 * The same proof rules as the finish routes (escrowLedgerWait.js) decide whether the
 * transaction landed or can no longer succeed. Until then the reservation stays pending.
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

  async function reconcileOne(reqRecord) {
    const facts = await discover(reqRecord);
    if (!facts) return 'skipped';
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
      const rows = await donorStore.listNoLlsCandidates(BATCH);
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
