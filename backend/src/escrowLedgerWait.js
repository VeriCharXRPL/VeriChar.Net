/**
 * Where a signed Xaman EscrowCreate stands when the ledger does not show it yet.
 * https://xrpl.org/docs/concepts/transactions/reliable-transaction-submission
 *
 * With LastLedgerSequence: the ledger never includes the transaction after that ledger, so a
 * transaction still not found once the validated ledger reaches it has failed.
 *
 * Without LastLedgerSequence (Xaman skips autofill for multisignature transactions): the same
 * xrpl.org page says there is no limit to how much later the transaction can be included.
 * 1000 ledgers is a VeriChar waiting limit, far longer than the 4 ledgers xrpl.org recommends
 * for automated submission; it does not prove the transaction can never land. The transaction
 * is checked again before the reservation is released.
 */
const NO_LAST_LEDGER_WAIT = 1000;

class LedgerUnavailable extends Error {}

function tracksLedgerWait(reqRecord, found) {
  if (Number.isInteger(found.lastLedgerSequence)) return true;
  return reqRecord.method === 'xaman' && (Boolean(found.hash) || (found.state === 'waiting_for_ledger' && found.payloadResolved === true));
}

/** Returns the failure reason when waiting should end, else null. */
async function ledgerWaitEnded({ ledger, donorStore }, reqRecord, found) {
  if (!tracksLedgerWait(reqRecord, found) || !ledger || typeof ledger.validatedLedgerIndex !== 'function') return null;
  let current;
  try {
    current = await ledger.validatedLedgerIndex();
  } catch {
    throw new LedgerUnavailable('testnet_unavailable');
  }
  if (Number.isInteger(found.lastLedgerSequence)) return current >= found.lastLedgerSequence ? 'LastLedgerSequence passed' : null;
  if (typeof donorStore.startLedgerWait !== 'function') return null;
  const started = Number.isInteger(reqRecord.ledgerWaitStarted)
    ? reqRecord.ledgerWaitStarted
    : await donorStore.startLedgerWait(reqRecord.id, current);
  if (current <= started + NO_LAST_LEDGER_WAIT) return null;
  if (found.hash) {
    let landed;
    try {
      if (typeof ledger.inspectEscrowCreateTx === 'function') {
        const again = await ledger.inspectEscrowCreateTx(found.hash);
        landed = Boolean(again && again.status !== 'pending');
      } else {
        landed = Boolean(await ledger.readEscrowCreateTx(found.hash));
      }
    } catch {
      throw new LedgerUnavailable('testnet_unavailable');
    }
    // It reached the ledger between the two reads: leave it for the next check, which reads it first.
    if (landed) return null;
  }
  return 'ledger wait ended';
}

module.exports = { NO_LAST_LEDGER_WAIT, LedgerUnavailable, tracksLedgerWait, ledgerWaitEnded };
