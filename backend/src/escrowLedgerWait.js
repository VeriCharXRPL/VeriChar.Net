'use strict';

/**
 * Where a signed Xaman EscrowCreate stands when the ledger does not show it yet.
 * https://xrpl.org/docs/concepts/transactions/reliable-transaction-submission
 *
 * With LastLedgerSequence: the ledger never includes the transaction after that ledger, so a
 * transaction still not found once the validated ledger reaches it has failed.
 *
 * Without LastLedgerSequence (Xaman skips autofill for multisignature transactions): xrpl.org
 * says a transaction with no expiration can be included at any later time. Waiting longer is
 * not proof of failure, so the reservation stays pending until failure is proven:
 *
 * 1. tx by hash. A validated result is final: tesSUCCESS links, any other result failed.
 *    https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/transaction-methods/tx
 *    txnNotFound alone is not final.
 * 2. If the hash is not in a validated ledger, the signed Sequence can no longer be used once
 *    the account's Sequence in a validated ledger is greater than it. A transaction uses its
 *    sequence only when it is included in a validated ledger, including tec results.
 *    https://xrpl.org/docs/references/protocol/data-types/basic-data-types
 *    https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/account-methods/account_info
 *    A TicketSequence is used up when that Ticket is gone from the validated ledger.
 *    https://xrpl.org/docs/concepts/accounts/tickets
 * 3. EscrowCreate fails with tecNO_PERMISSION when the parent close time is strictly after
 *    CancelAfter (rippled EscrowCreate::doApply). Both are seconds since the Ripple Epoch,
 *    2000-01-01T00:00:00Z. The next ledger's parent close time is the latest validated
 *    ledger's close_time, so a validated close_time strictly after CancelAfter means the
 *    create can no longer succeed.
 *    https://xrpl.org/docs/references/protocol/transactions/types/escrowcreate
 *    https://xrpl.org/docs/references/protocol/data-types/basic-data-types
 *
 * After a sequence, ticket, or CancelAfter proof, the hash is read again. If it validated in
 * the meantime, that result wins.
 */

const xrpl = require('xrpl');

class LedgerUnavailable extends Error {}

// Last validated ledger index seen by this server, per ledger. Any earlier validated index
// is at or below the index at which a new gift is created and signed.
const knownLedgerIndexes = new WeakMap();
const validLedgerIndex = (index) => Number.isSafeInteger(index) && index >= 1;

async function startLedgerIndex(ledger) {
  if (!ledger) return null;
  let index = null;
  if (typeof ledger.validatedLedgerIndex === 'function') {
    try { index = await ledger.validatedLedgerIndex(); } catch { /* use the cached lower bound */ }
  }
  if (validLedgerIndex(index)) {
    const previous = knownLedgerIndexes.get(ledger);
    if (!previous || index > previous) knownLedgerIndexes.set(ledger, index);
    return index;
  }
  const cached = [knownLedgerIndexes.get(ledger)];
  if (typeof ledger.lastKnownValidatedLedgerIndex === 'function') cached.push(ledger.lastKnownValidatedLedgerIndex());
  const valid = cached.filter(validLedgerIndex);
  return valid.length ? Math.max(...valid) : null;
}

function decodeSignedEscrow(hex) {
  if (typeof hex !== 'string' || hex.length < 2 || hex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(hex)) return null;
  let tx;
  try {
    tx = xrpl.decode(hex);
  } catch {
    return null;
  }
  if (!tx || tx.TransactionType !== 'EscrowCreate') return null;
  let hash;
  try {
    hash = xrpl.hashes.hashSignedTx(hex).toUpperCase();
  } catch {
    return null;
  }
  const ticket = Number.isInteger(tx.TicketSequence) && tx.TicketSequence > 0 ? tx.TicketSequence : null;
  const sequence = Number.isInteger(tx.Sequence) ? tx.Sequence : null;
  return {
    hash,
    account: typeof tx.Account === 'string' ? tx.Account : null,
    sequence,
    ticketSequence: ticket,
    cancelAfter: Number.isInteger(tx.CancelAfter) ? tx.CancelAfter : null,
    lastLedgerSequence: Number.isInteger(tx.LastLedgerSequence) ? tx.LastLedgerSequence : null,
  };
}

function tracksLedgerWait(reqRecord, found) {
  if (Number.isInteger(found.lastLedgerSequence)) return true;
  return false;
}

function isNoLastLedger(reqRecord, found) {
  return Boolean(reqRecord && reqRecord.method === 'xaman' && found && found.signedTx && found.signedTx.lastLedgerSequence == null
    && (found.hash || found.signedTx.hash) && (found.state === 'waiting_for_ledger' ? found.payloadResolved === true : !found.state || found.hash));
}

async function lookupHash(ledger, hash) {
  if (!hash) return { status: 'pending' };
  if (typeof ledger.inspectEscrowCreateTx === 'function') return ledger.inspectEscrowCreateTx(hash);
  const created = await ledger.readEscrowCreateTx(hash);
  return created ? { status: 'ok', ...created } : { status: 'pending' };
}

async function validatedAccountSequence(ledger, account) {
  if (typeof ledger.validatedAccountSequence !== 'function') return null;
  return ledger.validatedAccountSequence(account);
}

async function ticketStillExists(ledger, account, ticketSequence) {
  if (typeof ledger.ticketExists !== 'function') return null;
  return ledger.ticketExists(account, ticketSequence);
}

/**
 * Decide a signed EscrowCreate that has no LastLedgerSequence.
 * Returns { kind: 'pending' } | { kind: 'landed', inspected } | { kind: 'failed', result }.
 */
async function judgeNoLastLedger(ledger, facts) {
  if (!facts || !facts.hash) return { kind: 'pending' };
  let inspected;
  try {
    inspected = await lookupHash(ledger, facts.hash);
  } catch {
    throw new LedgerUnavailable('testnet_unavailable');
  }
  if (inspected && inspected.status === 'ok') return { kind: 'landed', inspected };
  if (inspected && inspected.status === 'failed') return { kind: 'failed', result: inspected.result || 'failed', inspected };
  if (inspected && inspected.status === 'not_escrow_create') return { kind: 'failed', result: 'not_escrow_create', inspected };

  const recheck = async (result) => {
    let again;
    try {
      again = await lookupHash(ledger, facts.hash);
    } catch {
      throw new LedgerUnavailable('testnet_unavailable');
    }
    if (again && again.status === 'ok') return { kind: 'landed', inspected: again };
    if (again && again.status === 'failed') return { kind: 'failed', result: again.result || 'failed', inspected: again };
    if (again && again.status === 'not_escrow_create') return { kind: 'failed', result: 'not_escrow_create', inspected: again };
    return { kind: 'failed', result };
  };

  // txnNotFound alone is not final. xrpl.org tx: searched_all is present only when
  // min_ledger and max_ledger are given, and that range is at most 1000 ledgers.
  // server_info complete_ledgers is the range of ledgers this server has.
  // Before a Sequence, Ticket, or CancelAfter terminal, the history from the start
  // ledger through the current validated ledger must be complete.
  // https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/transaction-methods/tx
  // https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/server-info-methods/server_info
  try {
    if (typeof ledger.historyCovers !== 'function' || !Number.isInteger(facts.startLedgerIndex)) return { kind: 'pending' };
    const covered = await ledger.historyCovers(facts.startLedgerIndex);
    if (covered !== true) return { kind: 'pending' };
  } catch {
    throw new LedgerUnavailable('testnet_unavailable');
  }

  try {
    if (Number.isInteger(facts.ticketSequence) && facts.account) {
      const exists = await ticketStillExists(ledger, facts.account, facts.ticketSequence);
      if (exists === false) return recheck('Ticket consumed');
    } else if (Number.isInteger(facts.sequence) && facts.sequence > 0 && facts.account) {
      const sequence = await validatedAccountSequence(ledger, facts.account);
      if (Number.isInteger(sequence) && sequence > facts.sequence) return recheck('Sequence already used');
    }
    if (Number.isInteger(facts.cancelAfter) && typeof ledger.validatedCloseTime === 'function') {
      const closeTime = await ledger.validatedCloseTime();
      // Strictly after: rippled after() is true only when the close time is later than CancelAfter.
      if (Number.isSafeInteger(closeTime) && closeTime > facts.cancelAfter) return recheck('tecNO_PERMISSION');
    }
  } catch (error) {
    if (error instanceof LedgerUnavailable) throw error;
    throw new LedgerUnavailable('testnet_unavailable');
  }
  return { kind: 'pending' };
}

/** True only when the node has every ledger from the gift's start through LastLedgerSequence. */
async function lastLedgerHistoryCovers(ledger, reqRecord, lastLedgerSequence) {
  if (!ledger || typeof ledger.historyCovers !== 'function' || !Number.isInteger(reqRecord.startLedgerIndex)) return false;
  try {
    return (await ledger.historyCovers(reqRecord.startLedgerIndex, lastLedgerSequence)) === true;
  } catch {
    // Without readable history, absence of the transaction proves nothing.
    return false;
  }
}

/** LastLedgerSequence path only. Returns the failure reason or null. */
async function ledgerWaitEnded({ ledger }, reqRecord, found) {
  if (!Number.isInteger(found.lastLedgerSequence) || !ledger || typeof ledger.validatedLedgerIndex !== 'function') return null;
  let current;
  try {
    current = await ledger.validatedLedgerIndex();
  } catch {
    throw new LedgerUnavailable('testnet_unavailable');
  }
  if (!(current >= found.lastLedgerSequence)) return null;
  if (!(await lastLedgerHistoryCovers(ledger, reqRecord, found.lastLedgerSequence))) return null;
  // The transaction may have become visible since the first lookup. Let the next check handle it.
  if (found.hash) {
    let again;
    try {
      again = await lookupHash(ledger, found.hash);
    } catch {
      return null;
    }
    if (again && (again.status === 'ok' || again.status === 'failed' || again.status === 'not_escrow_create')) return null;
  }
  return 'LastLedgerSequence passed';
}

function factsFromRecord(reqRecord) {
  if (!reqRecord || !reqRecord.noLlsPending) return null;
  return {
    hash: reqRecord.signedTxHash,
    account: reqRecord.signedAccount,
    sequence: reqRecord.signedSequence,
    ticketSequence: reqRecord.signedTicketSequence,
    cancelAfter: Number.isInteger(reqRecord.signedCancelAfter) ? reqRecord.signedCancelAfter : reqRecord.cancelAfter,
    startLedgerIndex: reqRecord.startLedgerIndex,
  };
}

function factsFromFound(found) {
  const signed = found && found.signedTx;
  if (!signed) return null;
  return {
    hash: (found.hash || signed.hash || '').toUpperCase(),
    account: signed.account,
    sequence: signed.sequence,
    ticketSequence: signed.ticketSequence,
    cancelAfter: signed.cancelAfter,
  };
}

async function prepareNoLls({ donorStore }, reqRecord, found) {
  const fresh = isNoLastLedger(reqRecord, found) ? factsFromFound(found) : null;
  const known = reqRecord && reqRecord.noLlsPending ? factsFromRecord(reqRecord) : null;
  const facts = fresh || known;
  if (!facts || !facts.hash) return null;
  facts.startLedgerIndex = reqRecord.startLedgerIndex;
  if (fresh && donorStore && typeof donorStore.recordNoLlsPending === 'function') {
    const saved = await donorStore.recordNoLlsPending(reqRecord.id, fresh);
    if (saved) Object.assign(reqRecord, saved);
    else reqRecord.noLlsPending = true;
  }
  return facts;
}

module.exports = {
  LedgerUnavailable,
  startLedgerIndex,
  tracksLedgerWait,
  ledgerWaitEnded,
  lastLedgerHistoryCovers,
  decodeSignedEscrow,
  isNoLastLedger,
  judgeNoLastLedger,
  factsFromRecord,
  factsFromFound,
  prepareNoLls,
};
