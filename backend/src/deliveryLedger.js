'use strict';

/**
 * Read-only XRPL Testnet lookups for the delivery flow. Nothing here signs or submits.
 *
 * Checked against xrpl.org:
 * - ledger_entry { escrow: { owner, seq } } on the validated ledger returns the Escrow
 *   entry (Account, Destination, DestinationTag, Amount, Condition, CancelAfter,
 *   FinishAfter, PreviousTxnID) or entryNotFound once it is finished or cancelled.
 *   https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/ledger-methods/ledger_entry
 *   https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/escrow
 * - The Escrow ID is SHA-512Half(0x0075, owner, sequence); OfferSequence comes from the
 *   EscrowCreate that PreviousTxnID names (escrowAutoCancel.resolveOfferSequence).
 * - account_objects on the destination also lists escrows it will receive.
 *   https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/account-methods/account_objects
 * - EscrowFinish / EscrowCancel carry Owner and OfferSequence; tx and account_tx return
 *   validated results with TransactionResult in meta.
 *   https://xrpl.org/docs/references/protocol/transactions/types/escrowfinish
 *   https://xrpl.org/docs/references/protocol/transactions/types/escrowcancel
 *   https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/account-methods/account_tx
 */

const xrpl = require('xrpl');
const { resolveOfferSequence } = require('./escrowAutoCancel');
const { fetchEscrowFacts } = require('./vendorVerification');
const { checkDonorEscrowReserve } = require('./reserves');
const { fromXrplTime } = require('./xrplEpoch');

const TX_HASH_RE = /^[0-9A-F]{64}$/i;
const MAX_CANDIDATES = 20;
const ACCOUNT_TX_LIMIT = 200;

function isNotFound(error) {
  return error?.data?.error === 'entryNotFound' || /entryNotFound/.test(error?.message || '')
    || error?.data?.error === 'txnNotFound' || /txnNotFound/.test(error?.message || '');
}

function factsFromEntry(node, { owner, sequence, createTxHash, createdAt, needMemo }) {
  return {
    owner,
    sequence,
    destination: node.Destination,
    destinationTag: Number.isInteger(node.DestinationTag) ? node.DestinationTag : null,
    amount: node.Amount,
    condition: typeof node.Condition === 'string' ? node.Condition.toUpperCase() : null,
    cancelAfter: Number.isInteger(node.CancelAfter) ? node.CancelAfter : null,
    finishAfter: Number.isInteger(node.FinishAfter) ? node.FinishAfter : null,
    createTxHash,
    createdAt: createdAt || null,
    needMemo: needMemo || null,
    // Escrow entry PreviousTxnLgrSeq is the ledger of the transaction that last touched the
    // entry; an escrow is never modified in place, so while it names the EscrowCreate it is the
    // EscrowCreate's ledger index (xrpl.org Escrow entry, common fields).
    createLedgerIndex: Number.isInteger(node.PreviousTxnLgrSeq) && typeof node.PreviousTxnID === 'string'
      && typeof createTxHash === 'string' && node.PreviousTxnID.toUpperCase() === createTxHash.toUpperCase()
      ? node.PreviousTxnLgrSeq : null,
  };
}

/** The escrow (owner, sequence) as the validated ledger has it, or null if absent. */
async function readEscrow(client, { owner, sequence }) {
  let response;
  try {
    response = await client.request({
      command: 'ledger_entry', escrow: { owner, seq: sequence }, ledger_index: 'validated', api_version: 2,
    });
  } catch (error) {
    if (isNotFound(error)) return null;
    throw error;
  }
  const node = response.result?.node;
  if (!node || node.LedgerEntryType !== 'Escrow' || node.Account !== owner) return null;
  const { offerSequence, createTxHash, createdAt, needMemo } = await resolveOfferSequence(client, node, owner);
  if (offerSequence !== sequence) return null;
  return factsFromEntry(node, { owner, sequence, createTxHash, createdAt, needMemo });
}

/** Unlinked-candidate discovery: escrows payable to `destination` (first page, capped). */
async function listEscrowsTo(client, destination, { limit = MAX_CANDIDATES } = {}) {
  const response = await client.request({
    command: 'account_objects', account: destination, type: 'escrow', ledger_index: 'validated', limit: 200,
  });
  const out = [];
  for (const node of response.result?.account_objects || []) {
    if (out.length >= limit) break;
    if (node.LedgerEntryType !== 'Escrow' || node.Destination !== destination || node.Account === destination) continue;
    try {
      const { offerSequence, createTxHash, createdAt, needMemo } = await resolveOfferSequence(client, node, node.Account);
      out.push(factsFromEntry(node, { owner: node.Account, sequence: offerSequence, createTxHash, createdAt, needMemo }));
    } catch {
      // An entry whose creating transaction cannot be proven is skipped, not guessed.
    }
  }
  return out;
}

/** Escrows the donor `owner` funded that are still open (first page, capped). */
async function listEscrowsOwnedBy(client, owner, { limit = MAX_CANDIDATES } = {}) {
  const response = await client.request({
    command: 'account_objects', account: owner, type: 'escrow', ledger_index: 'validated', limit: 200,
  });
  const out = [];
  for (const node of response.result?.account_objects || []) {
    if (out.length >= limit) break;
    if (node.LedgerEntryType !== 'Escrow' || node.Account !== owner) continue;
    try {
      const { offerSequence, createTxHash, createdAt, needMemo } = await resolveOfferSequence(client, node, owner);
      out.push(factsFromEntry(node, { owner, sequence: offerSequence, createTxHash, createdAt, needMemo }));
    } catch {
      // Skipped, not guessed (see listEscrowsTo).
    }
  }
  return out;
}

// Account flags (xrpl.org AccountRoot): lsfRequireDestTag 0x00020000, lsfDepositAuth 0x01000000.
const LSF_REQUIRE_DEST_TAG = 0x00020000;
const LSF_DEPOSIT_AUTH = 0x01000000;

/**
 * Settings of an account on the validated ledger that matter for gifts to it.
 * A vendor with RequireDest set makes the ledger itself refuse untagged incoming funds
 * (tecDST_TAG_NEEDED), so a gift cannot be sent without the need's tag.
 * https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/accountroot
 * https://xrpl.org/docs/references/protocol/transactions/types/accountset
 */
async function accountSettings(client, address) {
  try {
    const response = await client.request({ command: 'account_info', account: address, ledger_index: 'validated' });
    const flags = Number(response.result?.account_data?.Flags || 0);
    return {
      exists: true,
      requireDestTag: (flags & LSF_REQUIRE_DEST_TAG) !== 0,
      depositAuth: (flags & LSF_DEPOSIT_AUTH) !== 0,
    };
  } catch (error) {
    if (error?.data?.error === 'actNotFound' || /actNotFound/.test(error?.message || '')) {
      return { exists: false, requireDestTag: false, depositAuth: false };
    }
    throw error;
  }
}

/**
 * Inspect an EscrowCreate by hash, distinguishing pending (not yet validated/found),
 * validated failure (e.g. tecINSUFFICIENT_RESERVE), wrong transaction type, and success.
 */
async function inspectEscrowCreateTx(client, txHash) {
  if (typeof txHash !== 'string' || !TX_HASH_RE.test(txHash)) return { status: 'pending' };
  let response;
  try {
    response = await client.request({ command: 'tx', transaction: txHash.toUpperCase(), binary: false, api_version: 2 });
  } catch (error) {
    if (isNotFound(error)) return { status: 'pending' };
    throw error;
  }
  const shape = txShape(response.result);
  const { tx, meta } = shape;
  if (!shape.validated || !meta) return { status: 'pending' };
  if (tx.TransactionType !== 'EscrowCreate') return { status: 'not_escrow_create', hash: shape.hash };
  const details = {
    owner: tx.Account,
    destination: tx.Destination,
    destinationTag: Number.isInteger(tx.DestinationTag) ? tx.DestinationTag : null,
    condition: typeof tx.Condition === 'string' ? tx.Condition.toUpperCase() : null,
  };
  const needMemo = require('./needMemo').readNeedMemo(tx.Memos);
  if (needMemo) details.needMemo = needMemo;
  if (meta.TransactionResult !== 'tesSUCCESS') {
    return { status: 'failed', result: String(meta.TransactionResult || 'unknown'), hash: shape.hash, ...details };
  }
  const sequence = tx.Sequence === 0 && Number.isInteger(tx.TicketSequence) ? tx.TicketSequence : tx.Sequence;
  return { status: 'ok', ...details, sequence, hash: shape.hash };
}

/**
 * A validated, successful EscrowCreate by hash (the donor flow's proof that a gift exists).
 * Returns null when it is not found, not validated, not successful, or not an EscrowCreate.
 */
async function readEscrowCreateTx(client, txHash) {
  const inspected = await inspectEscrowCreateTx(client, txHash);
  if (inspected.status !== 'ok') return null;
  return { owner: inspected.owner, destination: inspected.destination, destinationTag: inspected.destinationTag, condition: inspected.condition, ...(inspected.needMemo ? { needMemo: inspected.needMemo } : {}), sequence: inspected.sequence, hash: inspected.hash };
}

function txShape(result) {
  // api_version 2 puts the transaction in tx_json; version 1 inlines it.
  const tx = result.tx_json || result.tx || result;
  return {
    tx,
    hash: String(result.hash || tx.hash || '').toUpperCase(),
    meta: result.meta || result.metaData,
    validated: result.validated === true,
    closeTimeIso: result.close_time_iso || null,
    ledgerIndex: Number.isInteger(result.ledger_index) ? result.ledger_index : null,
  };
}

function outcomeFrom(shape, { owner, sequence }) {
  const { tx, meta } = shape;
  if (!shape.validated || !meta || meta.TransactionResult !== 'tesSUCCESS') return null;
  if (tx.Owner !== owner || tx.OfferSequence !== sequence) return null;
  if (tx.TransactionType === 'EscrowFinish') return { state: 'released', txHash: shape.hash, closedAt: shape.closeTimeIso, account: tx.Account, ledgerIndex: shape.ledgerIndex };
  if (tx.TransactionType === 'EscrowCancel') return { state: 'refunded', txHash: shape.hash, closedAt: shape.closeTimeIso, account: tx.Account, ledgerIndex: shape.ledgerIndex };
  return null;
}

/**
 * What happened to an escrow: still open, released (EscrowFinish), refunded
 * (EscrowCancel), or closed but not found in the owner's recent history.
 * A supplied txHash is checked exactly; otherwise the owner's account_tx is scanned.
 */
async function findEscrowOutcome(client, { owner, sequence, txHash } = {}) {
  const live = await readEscrowStillOpen(client, { owner, sequence });
  if (live) return { state: 'open' };
  if (txHash !== undefined) {
    if (typeof txHash !== 'string' || !TX_HASH_RE.test(txHash)) return { state: 'closed_unknown', reason: 'invalid_tx_hash' };
    try {
      const response = await client.request({ command: 'tx', transaction: txHash.toUpperCase(), binary: false, api_version: 2 });
      const found = outcomeFrom(txShape(response.result), { owner, sequence });
      if (found) return found;
    } catch (error) {
      if (!isNotFound(error)) throw error;
    }
  }
  const response = await client.request({
    command: 'account_tx', account: owner, ledger_index_min: -1, ledger_index_max: -1,
    limit: ACCOUNT_TX_LIMIT, forward: false, api_version: 2,
  });
  for (const entry of response.result?.transactions || []) {
    const found = outcomeFrom(txShape(entry), { owner, sequence });
    if (found) return found;
  }
  return { state: 'closed_unknown' };
}

async function readEscrowStillOpen(client, { owner, sequence }) {
  try {
    const response = await client.request({
      command: 'ledger_entry', escrow: { owner, seq: sequence }, ledger_index: 'validated', api_version: 2,
    });
    return Boolean(response.result?.node && response.result.node.LedgerEntryType === 'Escrow');
  } catch (error) {
    if (isNotFound(error)) return false;
    throw error;
  }
}

/** Validated ledger close time (Ripple-epoch seconds), for refund-window decisions. */
async function validatedCloseTime(client) {
  const response = await client.request({ command: 'ledger', ledger_index: 'validated' });
  const closeTime = response.result?.ledger?.close_time;
  if (!Number.isSafeInteger(closeTime)) throw new Error('no validated close time');
  return closeTime;
}

/** The latest validated ledger index (for a manual transaction's LastLedgerSequence). */
async function validatedLedgerIndex(client) {
  const response = await client.request({ command: 'ledger', ledger_index: 'validated' });
  const index = Number(response.result?.ledger_index ?? response.result?.ledger?.ledger_index);
  if (!Number.isSafeInteger(index) || index < 1) throw new Error('no validated ledger index');
  return index;
}

/**
 * Bundle the lookups behind one object so the API can be tested with a fake.
 * openClient: async () => connected xrpl.Client (Testnet only; client.js enforces it).
 */
async function readFeeDrops(client) {
  const response = await client.request({ command: 'fee' });
  const drops = (response.result && response.result.drops) || {};
  const base = String(drops.base_fee ?? '');
  const open = String(drops.open_ledger_fee ?? '');
  if (!/^\d+$/.test(base) || base === '0') return null;
  return { base_fee: base, open_ledger_fee: /^\d+$/.test(open) && open !== '0' ? open : base };
}


/**
 * Account Sequence from a validated ledger.
 * account_info with ledger_index validated. The response is final only when validated is true.
 * https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/account-methods/account_info
 */
async function validatedAccountSequence(client, account) {
  const response = await client.request({ command: 'account_info', account, ledger_index: 'validated' });
  if (response.result?.validated !== true) throw new Error('account sequence is not from a validated ledger');
  const sequence = Number(response.result?.account_data?.Sequence);
  if (!Number.isInteger(sequence) || sequence < 1) throw new Error('no account sequence');
  return sequence;
}

/**
 * Whether a Ticket is still in the validated ledger.
 * Tickets are listed by account_objects type ticket. A missing Ticket has been used.
 * https://xrpl.org/docs/concepts/accounts/tickets
 * Returns null if the listing is incomplete, so a partial page is not treated as absence.
 */
async function ticketExists(client, account, ticketSequence) {
  let marker;
  for (let page = 0; page < 20; page += 1) {
    const response = await client.request({
      command: 'account_objects', account, type: 'ticket', ledger_index: 'validated', limit: 200,
      ...(marker ? { marker } : {}),
    });
    if (response.result?.validated !== true) throw new Error('tickets are not from a validated ledger');
    const objects = response.result?.account_objects || [];
    if (objects.some((node) => node.LedgerEntryType === 'Ticket' && Number(node.TicketSequence) === ticketSequence)) return true;
    marker = response.result?.marker;
    if (!marker) return false;
  }
  return null;
}


/**
 * True when server_info complete_ledgers covers every ledger from fromIndex through
 * the latest validated ledger. A gap means a txnNotFound cannot prove absence.
 * https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/server-info-methods/server_info
 * https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/transaction-methods/tx
 */
function parseCompleteLedgers(text) {
  if (typeof text !== 'string' || text === 'empty' || text.trim() === '') return [];
  const ranges = [];
  for (const part of text.split(',')) {
    const m = part.trim().match(/^(\d+)(?:-(\d+))?$/);
    if (!m) return null;
    const a = Number(m[1]);
    const b = m[2] ? Number(m[2]) : a;
    ranges.push([Math.min(a, b), Math.max(a, b)]);
  }
  return ranges;
}

async function historyCovers(client, fromIndex, throughIndex = null) {
  if (!Number.isInteger(fromIndex) || fromIndex < 1) return false;
  if (throughIndex !== null && (!Number.isInteger(throughIndex) || throughIndex < fromIndex)) return false;
  const info = await client.request({ command: 'server_info' });
  const ranges = parseCompleteLedgers(info.result?.info?.complete_ledgers);
  if (!ranges) return false;
  const validated = await validatedLedgerIndex(client);
  if (throughIndex !== null && throughIndex > validated) return false;
  const end = throughIndex === null ? validated : throughIndex;
  let cursor = fromIndex;
  const sorted = ranges.slice().sort((a, b) => a[0] - b[0]);
  for (const [a, b] of sorted) {
    if (b < cursor) continue;
    if (a > cursor) return false;
    cursor = b + 1;
    if (cursor > end) return true;
  }
  return cursor > end;
}

function createDeliveryLedger({ openClient }) {
  let lastKnown = null;
  function remember(value) {
    if (typeof value !== 'number' && !(typeof value === 'string' && /^\d+$/.test(value))) return;
    const index = Number(value);
    if (Number.isSafeInteger(index) && index >= 1 && (lastKnown === null || index > lastKnown)) lastKnown = index;
  }
  function observe(req, response) {
    const r = response && response.result;
    if (!r || r.error || r.status === 'error') return;
    if (req && req.command === 'server_info') {
      remember(r.info && r.info.validated_ledger && r.info.validated_ledger.seq);
      return;
    }
    const requestedValidated = req && req.ledger_index === 'validated';
    if (r.validated === true || (requestedValidated && r.validated !== false)) {
      remember(r.ledger_index ?? (r.ledger && r.ledger.ledger_index));
    }
    if (req && req.command === 'account_tx' && Array.isArray(r.transactions)) {
      for (const entry of r.transactions) {
        const tx = entry && (entry.tx_json ? entry : (entry.tx || entry));
        if (entry && entry.validated === true) remember(entry.ledger_index ?? (tx && tx.ledger_index));
      }
    }
  }
  async function withClient(fn) {
    const client = await openClient();
    try {
      const observed = new Proxy(client, {
        get(target, prop) {
          const value = Reflect.get(target, prop, target);
          if (prop === 'request' && typeof value === 'function') {
            return async (req, ...rest) => {
              const response = await value.call(target, req, ...rest);
              try { observe(req, response); } catch { /* a cache miss does not change the read */ }
              return response;
            };
          }
          return typeof value === 'function' ? value.bind(target) : value;
        },
      });
      return await fn(observed);
    } finally {
      if (client.isConnected()) {
        try { await client.disconnect(); } catch { /* closing errors do not change the answer */ }
      }
    }
  }
  return {
    readEscrow: (q) => withClient((c) => readEscrow(c, q)),
    listEscrowsTo: (destination, opts) => withClient((c) => listEscrowsTo(c, destination, opts)),
    findEscrowOutcome: (q) => withClient((c) => findEscrowOutcome(c, q)),
    validatedCloseTime: () => withClient((c) => validatedCloseTime(c)),
    validatedLedgerIndex: () => withClient(async (c) => {
      const index = await validatedLedgerIndex(c);
      remember(index);
      return index;
    }),
    lastKnownValidatedLedgerIndex: () => lastKnown,
    validatedAccountSequence: (account) => withClient((c) => validatedAccountSequence(c, account)),
    historyCovers: (fromIndex, throughIndex = null) => withClient((c) => historyCovers(c, fromIndex, throughIndex)),
    ticketExists: (account, ticketSequence) => withClient((c) => ticketExists(c, account, ticketSequence)),
    listEscrowsOwnedBy: (owner, opts) => withClient((c) => listEscrowsOwnedBy(c, owner, opts)),
    accountSettings: (address) => withClient((c) => accountSettings(c, address)),
    readEscrowCreateTx: (txHash) => withClient((c) => readEscrowCreateTx(c, txHash)),
    inspectEscrowCreateTx: (txHash) => withClient((c) => inspectEscrowCreateTx(c, txHash)),
    // The release gate's own reader (vendorVerification.fetchEscrowFacts), for confirmation.
    escrowFacts: (q) => withClient((c) => fetchEscrowFacts(c, q)),
    checkDonorReserve: (q) => withClient((c) => checkDonorEscrowReserve(c, q)),
    // Live fee drops (base_fee, open_ledger_fee) so the vendor page can floor EscrowFinish
    // at the current reference fee instead of a hardcoded 10 drops.
    readFee: () => withClient((c) => readFeeDrops(c)),
  };
}

module.exports = {
  readEscrow,
  listEscrowsTo,
  listEscrowsOwnedBy,
  accountSettings,
  readEscrowCreateTx,
  inspectEscrowCreateTx,
  findEscrowOutcome,
  validatedCloseTime,
  validatedLedgerIndex,
  createDeliveryLedger,
  xrplTimeToIso: (rippleSeconds) => new Date(fromXrplTime(rippleSeconds)).toISOString(),
};
