'use strict';

const { canonicalize } = require('./releaseKit');
const { yearBounds, decodeCursor, encodeCursor, earningsRecord, buildEarningsPage, summarize, EarningsError, MAX_LIMIT } = require('./earningsExport');

function checkEarningsScope(scope) {
  if (scope !== 'verichar' && scope !== 'veripro') throw new EarningsError('invalid_scope', 'scope');
}

/**
 * Storage for the donor side (Testnet): donor gift requests, each with the release lock the
 * donor's own device made, and each need's two registered release keys (migrations 008 and
 * 009). Memory (tests, local) and Postgres with one interface.
 *
 * Own-oracle model (Q1): VeriChar's own oracle gives each need two release keys, one vendor key and one charity key,
 * neither held by VeriChar. Holds public
 * data only: PREIMAGE-SHA-256 conditions, public XRPL addresses, amounts, tags, ledger
 * hashes, P-256 public release keys with their signed key statements, and each gift's
 * release kit as the donor's device sent it: a sealed envelope (AES-256-GCM; useless without
 * the sealing key) and two key shares, one encrypted to the need's vendor key and one to its
 * charity key; plus, after the charity confirms delivery, the charity's half re-locked to the
 * vendor key. Never a preimage, fulfillment, sealing key, private key, or readable share.
 *
 * Rules both stores enforce:
 * - a condition is used by at most one gift request, ever, and never one an already linked
 *   escrow carries (once a fulfillment is revealed by an EscrowFinish, any other escrow
 *   with that condition could be finished by anyone);
 * - while a request for a need is started and not expired, no second request for that
 *   need can start (two donors must not lock gifts for the same need at once);
 * - a need's vendor key and charity key are each registered once and never changed, and
 *   are different keys; a gift's kit and its charity half are each written once.
 * There is no release condition pool: conditions come only from the donor's device.
 */

const { Pool } = require('pg');

const iso = (v) => (v == null ? null : new Date(v).toISOString());
const clone = (v) => (v == null ? v : JSON.parse(JSON.stringify(v)));

function requestFromRow(r) {
  return {
    id: r.id,
    needId: r.need_id,
    condition: r.condition,
    destination: r.destination,
    destinationTag: Number(r.destination_tag),
    amountDrops: String(r.amount_drops),
    cancelAfter: Number(r.cancel_after),
    method: r.method,
    donorAccount: r.donor_account || null,
    payloadUuid: r.payload_uuid || null,
    status: r.status,
    createTxHash: r.create_tx_hash || null,
    escrowId: r.escrow_id || null,
    lastLedgerSequence: r.last_ledger_sequence == null ? null : Number(r.last_ledger_sequence),
    noLlsPending: r.no_lls_pending === true,
    signedTxHash: r.signed_tx_hash || null,
    signedSequence: r.signed_sequence == null ? null : Number(r.signed_sequence),
    signedTicketSequence: r.signed_ticket_sequence == null ? null : Number(r.signed_ticket_sequence),
    signedAccount: r.signed_account || null,
    signedCancelAfter: r.signed_cancel_after == null ? null : Number(r.signed_cancel_after),
    xamanHold: r.xaman_hold === true,
    startLedgerIndex: r.start_ledger_index == null ? null : Number(r.start_ledger_index),
    lastCheckedAt: iso(r.last_checked_at),
    createdAt: iso(r.created_at),
    expiresAt: iso(r.expires_at),
    linkedAt: iso(r.linked_at),
    conditionSource: r.condition_source,
    // Shipping tier snapshot taken when the donor started the gift (migration 028); null -> domestic_express.
    shippingTier: r.shipping_tier || null,
    shippingCutoffSeconds: r.shipping_cutoff_seconds == null ? null : Number(r.shipping_cutoff_seconds),
    rolledOverFromEscrowId: r.rolled_over_from_escrow_id || null,
    supersededByEscrowId: r.superseded_by_escrow_id || null,
    supersededAt: iso(r.superseded_at),
    quoteId: r.quote_id || null,
    quoteRateUsdPerXrp: r.quote_rate_usd_per_xrp || null,
    quoteSource: r.quote_source || null,
    quotedAt: iso(r.quoted_at),
    quoteExpiresAt: iso(r.quote_expires_at),
  };
}

function kitFromRow(r) {
  return {
    giftId: r.id,
    needId: r.need_id,
    condition: r.condition,
    conditionSource: r.condition_source,
    destination: r.destination,
    destinationTag: Number(r.destination_tag),
    amountDrops: String(r.amount_drops),
    cancelAfter: Number(r.cancel_after),
    status: r.status,
    escrowId: r.escrow_id || null,
    createTxHash: r.create_tx_hash || null,
    createdAt: iso(r.created_at),
    sealedEnvelope: r.sealed_envelope || null,
    oracleShares: r.oracle_shares || null,
    charityHalf: r.charity_half || null,
    charityHalfStatement: r.charity_half_statement || null,
    charityHalfAt: iso(r.charity_half_at),
    shippingTier: r.shipping_tier || null,
    shippingCutoffSeconds: r.shipping_cutoff_seconds == null ? null : Number(r.shipping_cutoff_seconds),
    rolledOverFromEscrowId: r.rolled_over_from_escrow_id || null,
    supersededByEscrowId: r.superseded_by_escrow_id || null,
    supersededAt: iso(r.superseded_at),
  };
}

function keyFromRow(r) {
  return {
    needId: r.need_id,
    role: r.role,
    keyId: r.key_id,
    publicKeyJwk: r.public_key_jwk,
    signerAddress: r.signer_address,
    signerPublicKey: r.signer_public_key,
    signature: r.signature,
    attestation: r.attestation,
    keyProtection: r.key_protection,
    signedBlob: r.signed_blob || null,
    ...(r.xaman_payload_uuid ? { payloadUuid: String(r.xaman_payload_uuid).toLowerCase() } : {}),
    ...(r.ml_kem_public_key ? { mlKemPublicKey: r.ml_kem_public_key } : {}),
    registeredAt: iso(r.registered_at),
  };
}

const sameKey = (a, b) => a.keyId === b.keyId && a.signerAddress === b.signerAddress;

function createMemoryDonorStore({ now = Date.now, linkedConditions = async () => [], deliveryStore = null, portalStore = null, veriproStore = null, resolveCharity = null } = {}) {
  const memorySources = { deliveryStore, portalStore, veriproStore, resolveCharity };
  const requests = new Map();
  const keys = new Map(); // `${needId}:${role}` -> key
  const strip = ({ sealedEnvelope, oracleShares, charityHalf, charityHalfStatement, charityHalfAt, ...out }) => clone(out);
  const kitOf = (r) => clone({
    giftId: r.id, needId: r.needId, condition: r.condition, conditionSource: r.conditionSource, destination: r.destination,
    destinationTag: r.destinationTag, amountDrops: String(r.amountDrops), cancelAfter: r.cancelAfter, status: r.status, escrowId: r.escrowId,
    createTxHash: r.createTxHash, createdAt: r.createdAt, sealedEnvelope: r.sealedEnvelope, oracleShares: r.oracleShares,
    charityHalf: r.charityHalf || null, charityHalfStatement: r.charityHalfStatement || null, charityHalfAt: r.charityHalfAt || null,
    shippingTier: r.shippingTier || null, shippingCutoffSeconds: r.shippingCutoffSeconds ?? null,
    rolledOverFromEscrowId: r.rolledOverFromEscrowId || null,
    supersededByEscrowId: r.supersededByEscrowId || null,
    supersededAt: r.supersededAt || null,
  });
  const keysFor = (needId) => ({ vendor: clone(keys.get(`${needId}:vendor`) || null), charity: clone(keys.get(`${needId}:charity`) || null) });
  const keyXamanRequests = new Map();
  const refundXamanRequests = new Map();
  return {
    bindCharityPortal(store) {
      memorySources.portalStore = store;
    },
    snapshotReleaseKeys() {
      const saved = new Map(keys);
      return () => {
        keys.clear();
        for (const [key, value] of saved) keys.set(key, value);
      };
    },
    removeUnfundedVendorReleaseKey(needId) {
      keys.delete(needId + ':vendor');
    },
    // Xaman sign requests kept across restarts (migration 047).
    async createReleaseKeyXamanRequest(r) {
      for (const [id, x] of keyXamanRequests) if (x.expiresAtMs <= r.createdAtMs - 24 * 60 * 60 * 1000) keyXamanRequests.delete(id);
      keyXamanRequests.set(r.id, { ...clone({ ...r, secretHash: undefined }), secretHash: Buffer.from(r.secretHash), outcome: null, consumedAt: null });
    },
    async getReleaseKeyXamanRequest(id) {
      const x = keyXamanRequests.get(id);
      return x ? { ...clone({ ...x, secretHash: undefined }), secretHash: Buffer.from(x.secretHash) } : null;
    },
    /** Records the first final outcome only; later calls keep the stored one. */
    async finishReleaseKeyXamanRequest(id, outcome, nowMs = now(), reason = null) {
      const x = keyXamanRequests.get(id);
      if (!x || x.outcome) return false;
      x.outcome = outcome;
      x.outcomeReason = reason;
      x.consumedAt = iso(nowMs);
      return true;
    },
    async recordNoLlsPending(id, facts) {
      const r = requests.get(id);
      if (!r || r.status !== 'started') return null;
      r.noLlsPending = true;
      if (facts.hash) r.signedTxHash = String(facts.hash).toUpperCase();
      if (facts.account) r.signedAccount = facts.account;
      if (Number.isInteger(facts.sequence)) r.signedSequence = facts.sequence;
      if (Number.isInteger(facts.ticketSequence)) r.signedTicketSequence = facts.ticketSequence;
      if (Number.isInteger(facts.cancelAfter)) {
        r.signedCancelAfter = facts.cancelAfter;
        r.cancelAfter = facts.cancelAfter;
      }
      return strip(r);
    },
    async recordSignedLls(id, { hash, lastLedgerSequence }) {
      const r = requests.get(id);
      if (!r || r.status !== 'started') return null;
      if (hash) r.signedTxHash = String(hash).toUpperCase();
      if (Number.isInteger(lastLedgerSequence)) r.lastLedgerSequence = lastLedgerSequence;
      r.xamanHold = true;
      return strip(r);
    },
    async listNoLlsCandidates(limit = 25, nowMs = now()) {
      const due = (r) => {
        if (r.status !== 'started' || r.method !== 'xaman') return false;
        if (!(r.xamanHold === true || r.noLlsPending === true)) return false;
        if (!r.lastCheckedAt) return true;
        const age = nowMs - Date.parse(r.createdAt);
        const wait = age < 60 * 60_000 ? 30_000 : age < 24 * 60 * 60_000 ? 5 * 60_000 : age < 7 * 24 * 60 * 60_000 ? 30 * 60_000 : 6 * 60 * 60_000;
        return nowMs - Date.parse(r.lastCheckedAt) >= wait;
      };
      return [...requests.values()]
        .filter(due)
        .sort((a, b) => (Date.parse(a.lastCheckedAt || 0) || 0) - (Date.parse(b.lastCheckedAt || 0) || 0) || Date.parse(a.createdAt) - Date.parse(b.createdAt))
        .slice(0, limit)
        .map(strip);
    },
    async markChecked(id, nowMs = now()) {
      const r = requests.get(id);
      if (r) r.lastCheckedAt = iso(nowMs);
    },
    async withReconcileLock(fn) {
      return fn();
    },
    async createRefundXamanRequest(r) {
      for (const [id, x] of refundXamanRequests) if (x.expiresAtMs <= r.createdAtMs - 24 * 60 * 60 * 1000) refundXamanRequests.delete(id);
      refundXamanRequests.set(r.id, clone(r));
    },
    async getRefundXamanRequest(id) {
      return clone(refundXamanRequests.get(id) || null);
    },
    async registerReleaseKey(record, nowMs = now()) {
      const portal = memorySources.portalStore;
      if (record.role === 'vendor' && portal && typeof portal.claimDestinationConflict === 'function') {
        const conflict = portal.claimDestinationConflict(record.needId, record.signerAddress);
        if (conflict) return { conflict };
      }
      const existing = keys.get(`${record.needId}:${record.role}`);
      if (existing) return sameKey(existing, record) ? { key: clone(existing), existing: true } : { conflict: 'release_key_already_registered' };
      const other = keys.get(`${record.needId}:${record.role === 'vendor' ? 'charity' : 'vendor'}`);
      if (other && other.keyId === record.keyId) return { conflict: 'release_key_reused' };
      const stored = { attestation: 'wallet_signature', keyProtection: 'software', signerPublicKey: null, signature: null, ...clone(record), registeredAt: iso(nowMs) };
      keys.set(`${record.needId}:${record.role}`, stored);
      return { key: clone(stored), existing: false };
    },
    async getReleaseKeys(needId) {
      return keysFor(needId);
    },
    async listReleaseKeys(needIds) {
      return new Map(needIds.map((id) => [id, keysFor(id)]));
    },
    async startRequest(record, nowMs = now()) {
      for (const r of requests.values()) {
        if (r.needId === record.needId && r.status === 'started' && (r.noLlsPending === true || r.xamanHold === true || Date.parse(r.expiresAt) > nowMs)) return { conflict: 'need_reserved' };
      }
      const used = [...requests.values()].some((r) => r.condition === record.condition) || (await linkedConditions()).includes(record.condition);
      if (used) return { conflict: 'condition_already_used' };
      if (record.quoteId && [...requests.values()].some((r) => r.quoteId === record.quoteId)) return { conflict: 'quote_already_used' };
      const stored = {
        ...clone(record), conditionSource: 'donor_device', status: 'started', payloadUuid: null, createTxHash: null, escrowId: null,
        createdAt: iso(nowMs), expiresAt: iso(record.expiresAt), linkedAt: null, charityHalf: null, charityHalfStatement: null, charityHalfAt: null,
        rolledOverFromEscrowId: record.rolledOverFromEscrowId || null, supersededByEscrowId: null, supersededAt: null,
        xamanHold: record.method === 'xaman', startLedgerIndex: Number.isInteger(record.startLedgerIndex) ? record.startLedgerIndex : null, lastCheckedAt: null,
        quoteId: record.quoteId || null,
        quoteRateUsdPerXrp: record.quoteRateUsdPerXrp || null,
        quoteSource: record.quoteSource || null,
        quotedAt: record.quotedAt ? iso(record.quotedAt) : null,
        quoteExpiresAt: record.quoteExpiresAt ? iso(record.quoteExpiresAt) : null,
      };
      const portal = memorySources.portalStore;
      if (portal && typeof portal.claimDestinationConflict === 'function') {
        const conflict = portal.claimDestinationConflict(record.needId, record.destination);
        if (conflict) return { conflict };
      }
      requests.set(record.id, stored);
      return strip(stored);
    },
    async setPayload(id, payloadUuid) {
      const r = requests.get(id);
      if (r) r.payloadUuid = payloadUuid;
    },
    async releaseReservation(id, nowMs = now(), { onlyUnsigned = false } = {}) {
      const r = requests.get(id);
      if (!r || r.status !== 'started') return false;
      if (onlyUnsigned && (r.noLlsPending === true || r.signedTxHash != null || (r.method === 'xaman' && r.lastLedgerSequence != null))) return false;
      const created = Date.parse(r.createdAt);
      const current = Date.parse(r.expiresAt);
      const next = Math.min(current, Math.max(created + 1, nowMs));
      r.expiresAt = iso(next);
      r.noLlsPending = false;
      r.xamanHold = false;
      return true;
    },
    hasGiftRequestsForNeed(needId) {
      for (const r of requests.values()) if (r.needId === needId) return true;
      return false;
    },
    async getRequest(id) {
      const r = requests.get(id);
      return r ? strip(r) : null;
    },
    async getReleaseKit(condition) {
      const r = [...requests.values()].find((x) => x.condition === condition);
      return r && r.conditionSource === 'donor_device' ? kitOf(r) : null;
    },
    async listLinkedKitsForDestination(destination) {
      return [...requests.values()].filter((r) => r.destination === destination && r.status === 'linked' && r.conditionSource === 'donor_device' && !r.supersededByEscrowId)
        .sort((a, b) => Date.parse(a.linkedAt) - Date.parse(b.linkedAt)).map(kitOf);
    },
    async isEscrowSuperseded(escrowId) {
      if (!escrowId) return false;
      for (const r of requests.values()) {
        if (r.escrowId === escrowId && r.supersededByEscrowId) return true;
      }
      return false;
    },
    async setCharityHalf(condition, { half, statement }, nowMs = now()) {
      const r = [...requests.values()].find((x) => x.condition === condition);
      if (!r || r.conditionSource !== 'donor_device') return { conflict: 'release_kit_not_found' };
      if (r.status !== 'linked') return { conflict: 'gift_not_linked' };
      if (r.supersededByEscrowId) return { conflict: 'escrow_superseded_by_rollover' };
      if (r.charityHalf) {
        return JSON.stringify(r.charityHalf) === JSON.stringify(half) ? { kit: kitOf(r), existing: true } : { conflict: 'charity_half_already_set' };
      }
      Object.assign(r, { charityHalf: clone(half), charityHalfStatement: clone(statement), charityHalfAt: iso(nowMs) });
      return { kit: kitOf(r), existing: false };
    },
    async markLinked(id, { escrowId, createTxHash, donorAccount }, nowMs = now()) {
      const r = requests.get(id);
      if (!r || r.status !== 'started') return null;
      Object.assign(r, { status: 'linked', escrowId, createTxHash, donorAccount: donorAccount || r.donorAccount, linkedAt: iso(nowMs) });
      if (r.rolledOverFromEscrowId) {
        for (const orig of requests.values()) {
          if (orig.escrowId === r.rolledOverFromEscrowId && !orig.supersededByEscrowId) {
            orig.supersededByEscrowId = escrowId;
            orig.supersededAt = iso(nowMs);
          }
        }
      }
      return strip(r);
    },
    /**
     * Released escrows paying one vendor, settled in one UTC year, with need info.
     * Memory mode reads the delivery and charity stores supplied by the caller.
     */
    async listReleasedEarnings({ destination, year, limit = 50, cursor = null, all = false, scope = 'verichar', sources = {} }) {
      checkEarningsScope(scope);
      yearBounds(year);
      const deliveryStore = sources.deliveryStore || memorySources.deliveryStore;
      const portalStore = sources.portalStore || memorySources.portalStore;
      const veriproStore = sources.veriproStore || memorySources.veriproStore;
      const resolveCharity = sources.resolveCharity || memorySources.resolveCharity;
      if (!deliveryStore || !portalStore || typeof deliveryStore.listAllEscrowsByDestination !== 'function') {
        throw new Error('earnings sources are unavailable');
      }
      const escrows = await deliveryStore.listAllEscrowsByDestination(destination);
      const giftByEscrow = new Map();
      for (const r of requests.values()) {
        if (r.escrowId && !giftByEscrow.has(r.escrowId)) giftByEscrow.set(r.escrowId, r.id);
      }
      const records = [];
      for (const e of escrows) {
        if (e.destination !== destination || e.status !== 'released') continue;
        const need = await portalStore.getNeed(e.needId);
        let isVeripro = false;
        let owner = null;
        if (veriproStore && typeof veriproStore.getJob === 'function') {
          isVeripro = Boolean(await veriproStore.getJob(e.needId));
        }
        if (need && typeof resolveCharity === 'function') {
          owner = await resolveCharity(need.applicationId);
          if (owner && owner.kind === 'veripro_member') isVeripro = true;
        }
        if ((scope === 'veripro') !== isVeripro) continue;
        const charityName = owner && owner.kind === 'charity' && owner.public_listing === true && owner.status === 'verified' && !owner.flagged_at
          ? (owner.public_name || '') : '';
        // VeriChar stores no per-gift USD amount; only the need carries an invoice total.
        records.push(earningsRecord({ ...e, giftId: giftByEscrow.get(e.id) || null, amountUsdCents: null }, need ? { ...need, charityName } : null));
      }
      return buildEarningsPage(records, { year, limit, cursor, all, scope });
    },
    async listRequestsByAccount(account) {
      return [...requests.values()].filter((r) => r.donorAccount === account)
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt)).slice(0, 100).map(strip);
    },
    async listAllRequestsByAccount(account) {
      return [...requests.values()].filter((r) => r.donorAccount === account)
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt)).map(strip);
    },
  };
}

// Serialize donor writes with releasing an unfunded VeriPro claim.
async function pgClaimDestinationConflict(client, needId, destination) {
  const { rows } = await client.query(
    `SELECT n.vendor_address, n.vendor_name, n.claimed_by_member_id,
            EXISTS (SELECT 1 FROM charity_need_events e WHERE e.need_id = n.id AND e.action = 'claim_released') AS was_released
       FROM charity_needs n WHERE n.id = $1 FOR SHARE`, [needId]);
  const n = rows[0];
  if (!n || (!n.claimed_by_member_id && n.vendor_name !== 'Deleted' && !n.was_released) || n.vendor_address === destination) return null;
  return n.vendor_address ? 'vendor_wallet_mismatch' : 'need_not_claimed';
}

function createPgDonorStore({ pool } = {}) {
  let connectionPool = pool;
  function getPool() {
    if (connectionPool) return connectionPool;
    if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is not configured.');
    connectionPool = new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: process.env.DATABASE_SSL === 'false' ? false : { rejectUnauthorized: true },
      max: 3,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 5_000,
    });
    return connectionPool;
  }
  async function inTransaction(fn) {
    const client = await getPool().connect();
    try {
      await client.query('BEGIN');
      const result = await fn(client);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      try { await client.query('ROLLBACK'); } catch { /* the original error matters */ }
      throw error;
    } finally {
      client.release();
    }
  }
  async function keysFor(needIds) {
    const out = new Map(needIds.map((id) => [id, { vendor: null, charity: null }]));
    if (needIds.length === 0) return out;
    const { rows } = await getPool().query('SELECT * FROM need_release_keys WHERE need_id = ANY($1::uuid[])', [needIds]);
    for (const row of rows) out.get(row.need_id)[row.role] = keyFromRow(row);
    return out;
  }
  return {

    // Xaman sign requests kept across restarts (migration 047).
    async createReleaseKeyXamanRequest(r) {
      await getPool().query('DELETE FROM release_key_xaman_requests WHERE expires_at < $1', [iso(r.createdAtMs - 24 * 60 * 60 * 1000)]);
      await getPool().query(
        `INSERT INTO release_key_xaman_requests (id, need_id, role, statement, message, public_key_jwk, ml_kem_public_key,
           key_protection, payload_uuid, secret_hash, created_at, expires_at)
         VALUES ($1, $2, $3, $4::jsonb, $5, $6::jsonb, $7, $8, $9, $10, $11, $12)`,
        [r.id, r.needId, r.role, JSON.stringify(r.statement), r.message, JSON.stringify(r.jwk), r.mlKemPublicKey || null,
          r.keyProtection, r.payloadUuid, Buffer.from(r.secretHash), iso(r.createdAtMs), iso(r.expiresAtMs)]
      );
    },
    async getReleaseKeyXamanRequest(id) {
      const { rows } = await getPool().query('SELECT * FROM release_key_xaman_requests WHERE id = $1', [id]);
      const x = rows[0];
      if (!x) return null;
      return {
        id: x.id, needId: x.need_id, role: x.role, statement: x.statement, message: x.message, jwk: x.public_key_jwk,
        mlKemPublicKey: x.ml_kem_public_key || null, keyProtection: x.key_protection,
        payloadUuid: String(x.payload_uuid).toLowerCase(), secretHash: Buffer.from(x.secret_hash),
        createdAtMs: new Date(x.created_at).getTime(), expiresAtMs: new Date(x.expires_at).getTime(),
        outcome: x.outcome || null, outcomeReason: x.outcome_reason || null, consumedAt: iso(x.consumed_at),
      };
    },
    /** Records the first final outcome only; later calls keep the stored one. */
    async finishReleaseKeyXamanRequest(id, outcome, nowMs = Date.now(), reason = null) {
      const { rowCount } = await getPool().query(
        'UPDATE release_key_xaman_requests SET outcome = $2, consumed_at = $3, outcome_reason = $4 WHERE id = $1 AND outcome IS NULL',
        [id, outcome, iso(nowMs), reason]
      );
      return rowCount === 1;
    },
    async recordNoLlsPending(id, facts) {
      const { rows } = await getPool().query(
        `UPDATE donor_gift_requests SET
           no_lls_pending = true,
           signed_tx_hash = COALESCE(signed_tx_hash, $2),
           signed_account = COALESCE(signed_account, $3),
           signed_sequence = COALESCE(signed_sequence, $4),
           signed_ticket_sequence = COALESCE(signed_ticket_sequence, $5),
           signed_cancel_after = COALESCE($6, signed_cancel_after),
           cancel_after = CASE WHEN $6 IS NULL THEN cancel_after ELSE $6 END
         WHERE id = $1 AND status = 'started'
         RETURNING *`,
        [id, facts.hash ? String(facts.hash).toUpperCase() : null, facts.account || null,
          Number.isInteger(facts.sequence) ? facts.sequence : null,
          Number.isInteger(facts.ticketSequence) ? facts.ticketSequence : null,
          Number.isInteger(facts.cancelAfter) ? facts.cancelAfter : null]
      );
      return rows[0] ? requestFromRow(rows[0]) : null;
    },
    async recordSignedLls(id, { hash, lastLedgerSequence }) {
      const { rows } = await getPool().query(
        `UPDATE donor_gift_requests SET
           signed_tx_hash = COALESCE(signed_tx_hash, $2),
           last_ledger_sequence = COALESCE($3, last_ledger_sequence),
           xaman_hold = true
         WHERE id = $1 AND status = 'started'
         RETURNING *`,
        [id, hash ? String(hash).toUpperCase() : null, Number.isInteger(lastLedgerSequence) ? lastLedgerSequence : null]
      );
      return rows[0] ? requestFromRow(rows[0]) : null;
    },
    async listNoLlsCandidates(limit = 25, nowMs = Date.now()) {
      const { rows } = await getPool().query(
        `SELECT * FROM donor_gift_requests
          WHERE status = 'started' AND method = 'xaman'
            AND (xaman_hold OR no_lls_pending)
            AND (
              last_checked_at IS NULL
              OR last_checked_at <= $2::timestamptz - (
                CASE
                  WHEN created_at > $2::timestamptz - interval '1 hour' THEN interval '30 seconds'
                  WHEN created_at > $2::timestamptz - interval '1 day' THEN interval '5 minutes'
                  WHEN created_at > $2::timestamptz - interval '7 days' THEN interval '30 minutes'
                  ELSE interval '6 hours'
                END
              )
            )
          ORDER BY last_checked_at ASC NULLS FIRST, created_at ASC
          LIMIT $1`,
        [limit, iso(nowMs)]
      );
      return rows.map(requestFromRow);
    },
    async markChecked(id, nowMs = Date.now()) {
      await getPool().query('UPDATE donor_gift_requests SET last_checked_at = $2 WHERE id = $1', [id, iso(nowMs)]);
    },
    async withReconcileLock(fn) {
      const client = await getPool().connect();
      try {
        const locked = await client.query('SELECT pg_try_advisory_lock($1) AS ok', [872341139]);
        if (!locked.rows[0] || locked.rows[0].ok !== true) return null;
        try {
          return await fn();
        } finally {
          await client.query('SELECT pg_advisory_unlock($1)', [872341139]);
        }
      } finally {
        client.release();
      }
    },
    async createRefundXamanRequest(r) {
      await getPool().query('DELETE FROM donor_refund_xaman_requests WHERE expires_at < $1', [iso(r.createdAtMs - 24 * 60 * 60 * 1000)]);
      await getPool().query(
        'INSERT INTO donor_refund_xaman_requests (id, escrow_id, payload_uuid, created_at, expires_at) VALUES ($1, $2, $3, $4, $5)',
        [r.id, r.escrowId, r.payloadUuid, iso(r.createdAtMs), iso(r.expiresAtMs)]
      );
    },
    async getRefundXamanRequest(id) {
      const { rows } = await getPool().query('SELECT * FROM donor_refund_xaman_requests WHERE id = $1', [id]);
      const x = rows[0];
      if (!x) return null;
      return {
        id: x.id, escrowId: x.escrow_id, payloadUuid: String(x.payload_uuid).toLowerCase(),
        createdAtMs: new Date(x.created_at).getTime(), expiresAtMs: new Date(x.expires_at).getTime(),
      };
    },
    async registerReleaseKey(record, nowMs = Date.now()) {
      return inTransaction(async (client) => {
        await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`release_keys:${record.needId}`]);
        if (record.role === 'vendor') {
          const conflict = await pgClaimDestinationConflict(client, record.needId, record.signerAddress);
          if (conflict) return { conflict };
        }
        const { rows } = await client.query('SELECT * FROM need_release_keys WHERE need_id = $1', [record.needId]);
        const existing = rows.find((r) => r.role === record.role);
        if (existing) {
          const key = keyFromRow(existing);
          return sameKey(key, record) ? { key, existing: true } : { conflict: 'release_key_already_registered' };
        }
        if (rows.some((r) => r.key_id === record.keyId)) return { conflict: 'release_key_reused' };
        const hasPayload = Boolean(record.payloadUuid);
        const inserted = await client.query(
          `INSERT INTO need_release_keys (need_id, role, key_id, public_key_jwk, signer_address, signer_public_key, signature,
             attestation, key_protection, registered_at, signed_blob, ml_kem_public_key${hasPayload ? ', xaman_payload_uuid' : ''})
           VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, $8, $9, $10, $11, $12${hasPayload ? ', $13' : ''}) RETURNING *`,
          [record.needId, record.role, record.keyId, JSON.stringify(record.publicKeyJwk), record.signerAddress,
            record.signerPublicKey || null, record.signature || null, record.attestation || 'wallet_signature',
            record.keyProtection || 'software', iso(nowMs), record.signedBlob || null, record.mlKemPublicKey || null,
            ...(hasPayload ? [record.payloadUuid] : [])]
        );
        return { key: keyFromRow(inserted.rows[0]), existing: false };
      });
    },
    async getReleaseKeys(needId) {
      return (await keysFor([needId])).get(needId);
    },
    async listReleaseKeys(needIds) {
      return keysFor(needIds);
    },
    async startRequest(record, nowMs = Date.now()) {
      try {
        return await inTransaction(async (client) => {
          // Serialize starts per need, then check the reservation.
          await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`donor_gift:${record.needId}`]);
          const held = await client.query(
            `SELECT 1 FROM donor_gift_requests WHERE need_id = $1 AND status = 'started' AND (no_lls_pending OR xaman_hold OR expires_at > $2) LIMIT 1`,
            [record.needId, iso(nowMs)]
          );
          if (held.rows[0]) return { conflict: 'need_reserved' };
          const claimConflict = await pgClaimDestinationConflict(client, record.needId, record.destination);
          if (claimConflict) return { conflict: claimConflict };
          const { rows } = await client.query(
            `INSERT INTO donor_gift_requests (id, need_id, condition, condition_source, sealed_envelope, oracle_shares,
               destination, destination_tag, amount_drops, cancel_after, method, donor_account, status, created_at, expires_at,
               last_ledger_sequence, shipping_tier, shipping_cutoff_seconds, rolled_over_from_escrow_id, xaman_hold, start_ledger_index,
               quote_id, quote_rate_usd_per_xrp, quote_source, quoted_at, quote_expires_at)
             VALUES ($1, $2, $3, 'donor_device', $4::jsonb, $5::jsonb, $6, $7, $8, $9, $10, $11, 'started', $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24)
             RETURNING *`,
            [record.id, record.needId, record.condition, JSON.stringify(record.sealedEnvelope), JSON.stringify(record.oracleShares),
              record.destination, record.destinationTag, record.amountDrops, record.cancelAfter,
              record.method, record.donorAccount || null, iso(nowMs), iso(record.expiresAt), record.lastLedgerSequence ?? null, record.shippingTier ?? null, record.shippingCutoffSeconds ?? null, record.rolledOverFromEscrowId || null, record.method === 'xaman', Number.isInteger(record.startLedgerIndex) ? record.startLedgerIndex : null,
              record.quoteId || null, record.quoteRateUsdPerXrp || null, record.quoteSource || null, record.quotedAt ? iso(record.quotedAt) : null, record.quoteExpiresAt ? iso(record.quoteExpiresAt) : null]
          );
          return requestFromRow(rows[0]);
        });
      } catch (error) {
        // UNIQUE (condition), or the condition-once trigger (migration 009).
        if (error && error.code === '23505') {
          if (error.constraint === 'donor_gift_requests_quote_id_uidx') return { conflict: 'quote_already_used' };
          return { conflict: 'condition_already_used' };
        }
        throw error;
      }
    },
    async getReleaseKit(condition) {
      const { rows } = await getPool().query(
        "SELECT * FROM donor_gift_requests WHERE condition = $1 AND condition_source = 'donor_device'", [condition]
      );
      return rows[0] ? kitFromRow(rows[0]) : null;
    },
    async listLinkedKitsForDestination(destination) {
      const { rows } = await getPool().query(
        `SELECT * FROM donor_gift_requests WHERE destination = $1 AND status = 'linked' AND condition_source = 'donor_device'
           AND superseded_by_escrow_id IS NULL
         ORDER BY linked_at ASC, id`, [destination]
      );
      return rows.map(kitFromRow);
    },
    async isEscrowSuperseded(escrowId) {
      if (!escrowId) return false;
      const { rows } = await getPool().query(
        'SELECT 1 FROM donor_gift_requests WHERE escrow_id = $1 AND superseded_by_escrow_id IS NOT NULL LIMIT 1',
        [escrowId]
      );
      return Boolean(rows[0]);
    },
    async setCharityHalf(condition, { half, statement }, nowMs = Date.now()) {
      return inTransaction(async (client) => {
        const { rows } = await client.query(
          "SELECT * FROM donor_gift_requests WHERE condition = $1 AND condition_source = 'donor_device' FOR UPDATE", [condition]
        );
        const row = rows[0];
        if (!row) return { conflict: 'release_kit_not_found' };
        if (row.status !== 'linked') return { conflict: 'gift_not_linked' };
        if (row.superseded_by_escrow_id) return { conflict: 'escrow_superseded_by_rollover' };
        if (row.charity_half) {
          // jsonb reorders keys, so compare canonical forms.
          const same = canonicalize(row.charity_half) === canonicalize(half);
          return same ? { kit: kitFromRow(row), existing: true } : { conflict: 'charity_half_already_set' };
        }
        const updated = await client.query(
          `UPDATE donor_gift_requests SET charity_half = $2::jsonb, charity_half_statement = $3::jsonb, charity_half_at = $4
           WHERE id = $1 RETURNING *`,
          [row.id, JSON.stringify(half), JSON.stringify(statement), iso(nowMs)]
        );
        return { kit: kitFromRow(updated.rows[0]), existing: false };
      });
    },
    async setPayload(id, payloadUuid) {
      await getPool().query('UPDATE donor_gift_requests SET payload_uuid = $2 WHERE id = $1', [id, payloadUuid]);
    },
    async releaseReservation(id, nowMs = Date.now(), { onlyUnsigned = false } = {}) {
      const { rowCount } = await getPool().query(
        `UPDATE donor_gift_requests
         SET expires_at = GREATEST(created_at + interval '1 millisecond', LEAST(expires_at, $2::timestamptz)),
             no_lls_pending = false,
             xaman_hold = false
         WHERE id = $1 AND status = 'started'
           AND ($3::boolean = false OR (
             no_lls_pending = false AND signed_tx_hash IS NULL
             AND (method <> 'xaman' OR last_ledger_sequence IS NULL)
           ))`,
        [id, iso(nowMs), onlyUnsigned]
      );
      return rowCount === 1;
    },
    async getRequest(id) {
      const { rows } = await getPool().query('SELECT * FROM donor_gift_requests WHERE id = $1', [id]);
      return rows[0] ? requestFromRow(rows[0]) : null;
    },
    async markLinked(id, { escrowId, createTxHash, donorAccount }, nowMs = Date.now()) {
      return inTransaction(async (client) => {
        const { rows } = await client.query(
          `UPDATE donor_gift_requests SET status = 'linked', escrow_id = $2, create_tx_hash = $3,
             donor_account = COALESCE($4, donor_account), linked_at = $5
           WHERE id = $1 AND status = 'started' RETURNING *`,
          [id, escrowId, createTxHash, donorAccount || null, iso(nowMs)]
        );
        if (!rows[0]) return null;
        const linked = requestFromRow(rows[0]);
        if (linked.rolledOverFromEscrowId) {
          await client.query(
            `UPDATE donor_gift_requests SET superseded_by_escrow_id = $2, superseded_at = $3
             WHERE escrow_id = $1 AND superseded_by_escrow_id IS NULL`,
            [linked.rolledOverFromEscrowId, escrowId, iso(nowMs)]
          );
        }
        return linked;
      });
    },
    /**
     * Released escrows paying one vendor, settled in one UTC year, joined to each need.
     * One consistent snapshot supplies both the page and the full-year totals.
     */
    async listReleasedEarnings({ destination, year, limit = 50, cursor = null, all = false, scope = 'verichar' }) {
      checkEarningsScope(scope);
      const { start, end } = yearBounds(year);
      if (!Number.isInteger(limit) || limit < 1 || limit > MAX_LIMIT) throw new EarningsError('invalid_limit', 'limit');
      const after = decodeCursor(cursor, { year, scope });
      const select = `SELECT e.id, e.need_id, e.status, date_trunc('milliseconds', e.closed_at) AS closed_at,
          e.destination_tag, e.cancel_after, e.amount_drops, e.create_tx_hash, e.close_tx_hash,
          n.item, n.quantity, n.unit_price_drops, n.total_drops, n.amount_usd_cents,
          CASE WHEN a.kind = 'charity' AND a.public_listing = TRUE AND a.status = 'verified' AND a.flagged_at IS NULL
               THEN a.public_name ELSE '' END AS charity_name,
          (SELECT g.id FROM donor_gift_requests g WHERE g.escrow_id = e.id ORDER BY g.created_at, g.id LIMIT 1) AS gift_id
        FROM charity_need_escrows e
        JOIN charity_needs n ON n.id = e.need_id
        LEFT JOIN applications a ON a.id = n.application_id`;
      const isVeripro = "(COALESCE(a.kind, '') = 'veripro_member' OR EXISTS (SELECT 1 FROM veripro_jobs j WHERE j.need_id = n.id))";
      const scopeSql = scope === 'veripro' ? isVeripro : 'NOT ' + isVeripro;
      const base = "e.destination = $1 AND e.status = 'released' AND " + scopeSql;
      const inYear = base + ' AND e.closed_at >= $2 AND e.closed_at < $3';
      const order = "ORDER BY date_trunc('milliseconds', e.closed_at) DESC, e.id DESC";
      const map = (r) => earningsRecord({
        id: r.id, needId: r.need_id, giftId: r.gift_id, status: r.status, closedAt: r.closed_at,
        destinationTag: r.destination_tag, cancelAfter: r.cancel_after, amountDrops: String(r.amount_drops),
        amountUsdCents: null, createTxHash: r.create_tx_hash, closeTxHash: r.close_tx_hash,
      }, {
        id: r.need_id, item: r.item, quantity: r.quantity,
        unitPriceDrops: r.unit_price_drops == null ? null : String(r.unit_price_drops),
        totalDrops: r.total_drops == null ? null : String(r.total_drops),
        amountUsdCents: r.amount_usd_cents,
        charityName: r.charity_name || '',
      });

      const client = await getPool().connect();
      try {
        await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
        const params = [destination, start, end];
        let where = inYear;
        if (after && !all) {
          params.push(after.closedAt, after.id);
          where += " AND (date_trunc('milliseconds', e.closed_at), e.id) < ($4::timestamptz, $5::uuid)";
        }
        let pageSql = select + ' WHERE ' + where + ' ' + order;
        if (!all) {
          params.push(limit + 1);
          pageSql += ' LIMIT $' + params.length;
        }
        const pageRows = (await client.query(pageSql, params)).rows.map(map);
        const hasMore = !all && pageRows.length > limit;
        const orders = hasMore ? pageRows.slice(0, limit) : pageRows;
        const yearly = all ? orders : (await client.query(select + ' WHERE ' + inYear + ' ' + order, [destination, start, end])).rows.map(map);
        const missing = await client.query(
          'SELECT count(*)::int AS count FROM charity_need_escrows e'
          + ' JOIN charity_needs n ON n.id = e.need_id'
          + ' LEFT JOIN applications a ON a.id = n.application_id'
          + ' WHERE ' + base + ' AND e.closed_at IS NULL', [destination]);
        await client.query('COMMIT');
        const last = orders[orders.length - 1];
        return {
          orders,
          totals: summarize(yearly),
          limit: all ? null : limit,
          nextCursor: hasMore && last ? encodeCursor({ year, scope, closedAt: last.closedAt, id: last.id }) : null,
          hasMore,
          missingClosedAtCount: missing.rows[0].count,
        };
      } catch (error) {
        try { await client.query('ROLLBACK'); } catch { /* keep the original error */ }
        throw error;
      } finally {
        client.release();
      }
    },
    async listRequestsByAccount(account) {
      const { rows } = await getPool().query(
        'SELECT * FROM donor_gift_requests WHERE donor_account = $1 ORDER BY created_at DESC LIMIT 100', [account]
      );
      return rows.map(requestFromRow);
    },
    async listAllRequestsByAccount(account) {
      const { rows } = await getPool().query(
        'SELECT * FROM donor_gift_requests WHERE donor_account = $1 ORDER BY created_at DESC, id', [account]
      );
      return rows.map(requestFromRow);
    },
  };
}

function createDefaultDonorStore(env = process.env) {
  const url = typeof env.DATABASE_URL === 'string' ? env.DATABASE_URL.trim() : '';
  return url ? createPgDonorStore() : createMemoryDonorStore();
}

module.exports = { createMemoryDonorStore, createPgDonorStore, createDefaultDonorStore };
