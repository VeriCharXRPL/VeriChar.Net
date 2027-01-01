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

  function signedFactsRecorded(reqRecord) {
    return reqRecord.noLlsPending === true || Boolean(reqRecord.signedTxHash);
  }

  function normalExpiryReached(reqRecord) {
    const expires = Date.parse(reqRecord.expiresAt);
    return Number.isFinite(expires) && now() >= expires;
  }

  async function release(reqRecord) {
    if (typeof donorStore.releaseReservation === 'function') await donorStore.releaseReservation(reqRecord.id, now());
    return 'released';
  }

  // Finish may record a signed transaction after reconcile read the payload.
  // Only release if the stored row still has no signed facts.
  async function releaseUnsigned(reqRecord) {
    if (typeof donorStore.releaseReservation !== 'function') return 'pending';
    const released = await donorStore.releaseReservation(reqRecord.id, now(), { onlyUnsigned: true });
    return released === true ? 'released' : 'pending';
  }

  async function releaseAtNormalExpiry(reqRecord) {
    if (!normalExpiryReached(reqRecord)) return 'pending';
    return releaseUnsigned(reqRecord);
  }

  // docs.xaman.dev payload get: a payload that cannot be fetched returns null.
  // Our REST client throws instead. Only HTTP 404, or a body saying the payload
  // does not exist, is missing. Timeouts, 429, 5xx and auth failures are transient.
  function payloadMissing(payload) {
    const meta = payload && payload.meta;
    return Boolean(meta && meta.exists === false);
  }

  function payloadGone(error) {
    return Boolean(error && (error.httpStatus === 404 || error.code === 'xaman_not_found'));
  }

  async function readPayload(reqRecord) {
    if (!xamanClient || !reqRecord.payloadUuid) return { kind: 'missing' };
    let payload;
    try {
      payload = await xamanClient.getPayload(reqRecord.payloadUuid);
    } catch (error) {
      if (payloadGone(error)) return { kind: 'missing' };
      return { kind: 'transient' };
    }
    if (payload == null || payloadMissing(payload)) return { kind: 'missing' };
    const found = verifySignedTxPayload(payload, {
      payloadUuid: reqRecord.payloadUuid,
      txType: 'EscrowCreate',
      expectedAccount: reqRecord.donorAccount || null,
      expiresAtMs: Date.parse(reqRecord.expiresAt),
      nowMs: now(),
    });
    return { kind: 'answer', found, payload };
  }

  async function linkByHash(reqRecord, hash) {
    if (!hash || !ledger || typeof ledger.inspectEscrowCreateTx !== 'function') return null;
    const inspected = await ledger.inspectEscrowCreateTx(hash);
    if (inspected && inspected.status === 'ok') return linkLanded(reqRecord, inspected);
    if (inspected && inspected.status === 'failed') {
      const original = reqRecord.rolledOverFromEscrowId ? await deliveryStore.getEscrow(reqRecord.rolledOverFromEscrowId) : null;
      const originalKnown = !reqRecord.rolledOverFromEscrowId || Boolean(original && original.owner);
      if (originalKnown && escrowBelongsToRequest(inspected, reqRecord, { originalOwner: original && original.owner })) {
        return release(reqRecord);
      }
      return 'pending';
    }
    return null;
  }

  async function followLls(reqRecord, found) {
    const hash = (found && found.hash) || reqRecord.signedTxHash;
    const lls = Number.isInteger(found && found.lastLedgerSequence) ? found.lastLedgerSequence : reqRecord.lastLedgerSequence;
    if (hash && Number.isInteger(lls) && typeof donorStore.recordSignedLls === 'function') {
      const saved = await donorStore.recordSignedLls(reqRecord.id, { hash, lastLedgerSequence: lls });
      if (saved) reqRecord = saved;
    }
    const linked = await linkByHash(reqRecord, hash);
    if (linked) return linked;
    if (!Number.isInteger(lls) || !ledger || typeof ledger.validatedLedgerIndex !== 'function') return 'pending';
    const current = await ledger.validatedLedgerIndex();
    if (current >= lls) {
      let covered = false;
      try {
        if (typeof ledger.historyCovers === 'function' && Number.isInteger(reqRecord.startLedgerIndex)) {
          covered = await ledger.historyCovers(reqRecord.startLedgerIndex, lls);
        }
      } catch {
        throw new LedgerUnavailable('testnet_unavailable');
      }
      const again = await linkByHash(reqRecord, hash);
      if (again) return again;
      return covered === true ? release(reqRecord) : 'pending';
    }
    return 'pending';
  }

  async function followNoLls(reqRecord, facts) {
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
      return release(reqRecord);
    }
    return 'pending';
  }

  async function storedSigned(reqRecord) {
    if (reqRecord.noLlsPending) return followNoLls(reqRecord, factsFromRecord(reqRecord));
    if (reqRecord.signedTxHash && Number.isInteger(reqRecord.lastLedgerSequence)) {
      return followLls(reqRecord, { hash: reqRecord.signedTxHash, lastLedgerSequence: reqRecord.lastLedgerSequence });
    }
    if (reqRecord.signedTxHash) {
      const linked = await linkByHash(reqRecord, reqRecord.signedTxHash);
      if (linked) return linked;
    }
    return null;
  }

  async function reconcileOne(reqRecord) {
    if (reqRecord.noLlsPending) {
      const facts = factsFromRecord(reqRecord);
      if (facts) return followNoLls(reqRecord, facts);
    }

    const read = await readPayload(reqRecord);
    if (read.kind === 'transient') return 'pending';

    if (read.kind === 'answer') {
      const found = read.found;
      if (found.error) {
        // A payload Xaman returned but that does not match is not proof it is gone.
        if (signedFactsRecorded(reqRecord)) {
          const stored = await storedSigned(reqRecord);
          if (stored) return stored;
        }
        return 'pending';
      }
      if (found.state === 'declined' || found.state === 'expired') {
        if (signedFactsRecorded(reqRecord)) {
          const stored = await storedSigned(reqRecord);
          if (stored) return stored;
        }
        return releaseAtNormalExpiry(reqRecord);
      }
      if (found.state === 'waiting_for_signature') {
        if (signedFactsRecorded(reqRecord) || Number.isInteger(reqRecord.lastLedgerSequence)) {
          const stored = await storedSigned(reqRecord);
          return stored || 'pending';
        }
        return releaseAtNormalExpiry(reqRecord);
      }
      if (found.state === 'wrong_network' || found.state === 'wrong_account' || found.state === 'tx_failed') {
        if (signedFactsRecorded(reqRecord) && found.state === 'tx_failed') {
          const stored = await storedSigned(reqRecord);
          if (stored) return stored;
        }
        if (!signedFactsRecorded(reqRecord)) return releaseUnsigned(reqRecord);
        return release(reqRecord);
      }

      const signedNoLls = found.signedTx && found.signedTx.lastLedgerSequence == null;
      if (signedNoLls || reqRecord.noLlsPending) {
        const facts = await prepareNoLls({ donorStore }, reqRecord, found);
        if (facts) return followNoLls(reqRecord, facts);
      }
      if (Number.isInteger(found.lastLedgerSequence) || (found.hash && !signedNoLls)) {
        if (found.state === 'waiting_for_ledger' || found.hash) return followLls(reqRecord, found);
      }
      if (found.state === 'waiting_for_ledger') {
        // Signed, but the blob is not available yet. Not unsigned.
        return 'pending';
      }
      return 'pending';
    }

    // Xaman is missing. CancelAfter is the bound only when no signed facts were recorded.
    if (signedFactsRecorded(reqRecord)) {
      const stored = await storedSigned(reqRecord);
      if (stored) return stored;
      return 'pending';
    }
    return unseenBlob(reqRecord);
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
      return releaseUnsigned(reqRecord);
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
