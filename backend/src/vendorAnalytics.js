'use strict';

/**
 * Plain-English vendor analytics (Vendor Portal v2), scoped to ONE vendor: only gifts whose
 * escrow Destination is the signed-in vendor's account. Pure: the caller passes that vendor's
 * escrows and their proofs (deliveryStore). Nothing here reads another vendor's data.
 *
 *   totalDeliveries        gifts where the vendor signed a proof of delivery
 *   pendingConfirmations   gifts whose signed proof is waiting for the charity
 *   releasedPayouts        gifts paid out on the ledger (EscrowFinish): count and total
 *   averageReleaseTime     mean time from the vendor's signed proof (or, without one, from
 *                          when the gift was linked) to the validated EscrowFinish
 */

const SCALE = 1_000_000n;

function dropsToXrp(drops) {
  const d = BigInt(drops);
  const whole = d / SCALE;
  const frac = (d % SCALE).toString().padStart(6, '0').replace(/0+$/, '');
  return frac ? `${whole}.${frac}` : whole.toString();
}

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

function humanDuration(seconds) {
  if (seconds == null) return null;
  if (seconds < 60) return 'under a minute';
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `about ${plural(minutes, 'minute')}`;
  const hours = Math.round(seconds / 3600);
  if (hours < 48) return `about ${plural(hours, 'hour')}`;
  return `about ${plural(Math.round(seconds / 86400), 'day')}`;
}

function summarizeVendor({ vendorAddress, escrows, proofs, nowMs = Date.now() }) {
  const mine = escrows.filter((e) => e.destination === vendorAddress);
  const byEscrow = new Map(mine.map((e) => [e.id, []]));
  for (const p of proofs) if (byEscrow.has(p.escrowId)) byEscrow.get(p.escrowId).push(p);

  let totalDeliveries = 0;
  let pendingConfirmations = 0;
  let disputed = 0;
  let awaitingDelivery = 0;
  let refunded = 0;
  let releasedCount = 0;
  let releasedDrops = 0n;
  const releaseSeconds = [];
  for (const e of mine) {
    const ps = byEscrow.get(e.id);
    const signed = ps.filter((p) => p.submittedAt);
    if (signed.length) totalDeliveries += 1;
    const pending = ps.some((p) => p.status === 'pending' && Date.parse(p.expiresAt) > nowMs);
    if (e.status === 'funded') {
      if (pending) pendingConfirmations += 1;
      else if (ps.some((p) => p.status === 'disputed')) disputed += 1;
      else if (!signed.length) awaitingDelivery += 1;
    }
    if (e.status === 'refunded') refunded += 1;
    if (e.status === 'released') {
      releasedCount += 1;
      releasedDrops += BigInt(e.amountDrops);
      const firstSigned = signed.map((p) => Date.parse(p.submittedAt)).filter(Number.isFinite).sort((a, b) => a - b)[0];
      const start = Number.isFinite(firstSigned) ? firstSigned : Date.parse(e.linkedAt);
      const end = Date.parse(e.closedAt);
      if (Number.isFinite(start) && Number.isFinite(end) && end >= start) releaseSeconds.push((end - start) / 1000);
    }
  }
  const avgSeconds = releaseSeconds.length ? Math.round(releaseSeconds.reduce((a, b) => a + b, 0) / releaseSeconds.length) : null;
  const totalXrp = dropsToXrp(releasedDrops);
  const summary = mine.length === 0
    ? 'No gifts yet. When a donor funds a need that names you, it shows up here.'
    : [
      `You have delivered ${plural(totalDeliveries, 'order')}.`,
      pendingConfirmations ? `${plural(pendingConfirmations, 'delivery', 'deliveries')} ${pendingConfirmations === 1 ? 'is' : 'are'} waiting for the charity to confirm.` : 'Nothing is waiting for a charity to confirm.',
      releasedCount ? `${plural(releasedCount, 'payout')} released, ${totalXrp} XRP in total.` : 'No payouts released yet.',
      avgSeconds != null ? `Payouts arrive ${humanDuration(avgSeconds)} after you prove delivery, on average.` : null,
    ].filter(Boolean).join(' ');
  return {
    vendorAddress,
    totalGifts: mine.length,
    totalDeliveries,
    pendingConfirmations,
    awaitingDelivery,
    disputed,
    refundedToDonors: refunded,
    releasedPayouts: { count: releasedCount, totalDrops: releasedDrops.toString(), totalXrp },
    averageReleaseTime: {
      seconds: avgSeconds,
      hours: avgSeconds == null ? null : Math.round((avgSeconds / 3600) * 10) / 10,
      label: avgSeconds == null ? 'No payouts yet' : humanDuration(avgSeconds),
      basedOn: releaseSeconds.length,
    },
    summary,
    feeNote: 'VeriChar charges vendors nothing (0% fee) and never holds your money.',
  };
}

module.exports = { summarizeVendor, humanDuration, dropsToXrp };
