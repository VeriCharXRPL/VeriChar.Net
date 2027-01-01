'use strict';

/**
 * Storage for the delivery flow (gifts, proofs, signature requests, audit events).
 * Memory store for tests and local runs; Postgres store for deployments
 * (migrations/007_delivery_confirmation.sql). Same interface, same rules:
 * - one live gift per need, one live proof per gift (a dispute keeps the gift frozen);
 * - status changes are conditional updates, so a race cannot confirm twice;
 * - every step appends an audit event with hash-only details;
 * - location evidence (deliveryLocation.js: GPS + photo-metadata hash, sealed ciphertext) is
 *   written in the SAME step as the proof (vendor) or the charity's confirmation request, kept
 *   apart from the proof, and never returned by any proof / gift / need read
 *   (listLocationEvidence is for internal review only).
 */

const { Pool } = require('pg');

const iso = (value) => (value == null ? null : new Date(value).toISOString());
const LIVE_PROOF = ['pending', 'confirmed', 'disputed'];

function escrowFromRow(r) {
  return {
    id: r.id,
    needId: r.need_id,
    owner: r.escrow_owner,
    sequence: Number(r.escrow_sequence),
    condition: r.condition,
    destination: r.destination,
    destinationTag: r.destination_tag == null ? null : Number(r.destination_tag),
    amountDrops: String(r.amount_drops),
    cancelAfter: Number(r.cancel_after),
    finishAfter: r.finish_after == null ? null : Number(r.finish_after),
    createTxHash: r.create_tx_hash,
    matchMethod: r.match_method || 'destination_tag',
    status: r.status,
    closeTxHash: r.close_tx_hash || null,
    releasedWithConfirmedProof: r.released_with_confirmed_proof == null ? null : r.released_with_confirmed_proof === true,
    closedAt: iso(r.closed_at),
    linkedAt: iso(r.linked_at),
    createLedgerIndex: r.create_ledger_index == null ? null : Number(r.create_ledger_index),
    closeLedgerIndex: r.close_ledger_index == null ? null : Number(r.close_ledger_index),
    createdOnLedgerAt: iso(r.created_on_ledger_at),
    // Shipping tier snapshot from when the escrow was linked (migration 028); null -> domestic_express.
    shippingTier: r.shipping_tier || null,
    shippingCutoffSeconds: r.shipping_cutoff_seconds == null ? null : Number(r.shipping_cutoff_seconds),
  };
}

function proofFromRow(r) {
  return {
    id: r.id,
    escrowId: r.escrow_id,
    needId: r.need_id,
    status: r.status,
    bundle: r.bundle,
    bundleHash: r.bundle_hash,
    receiverAddress: r.receiver_address,
    vendorStatement: r.vendor_statement,
    vendorSignature: r.vendor_signature || null,
    expiresAt: iso(r.expires_at),
    submittedAt: iso(r.submitted_at),
    decisionStatement: r.decision_statement || null,
    decisionSignature: r.decision_signature || null,
    decidedAt: iso(r.decided_at),
    decidedBy: r.decided_by || null,
    disputeReason: r.dispute_reason || null,
    releasePackage: r.release_package || null,
    createdAt: iso(r.created_at),
  };
}

function requestFromRow(r) {
  return {
    id: r.id,
    purpose: r.purpose,
    proofId: r.proof_id,
    applicationId: r.application_id || null,
    signerAddress: r.signer_address,
    secretHash: r.secret_hash,
    statement: r.statement,
    disputeReason: r.dispute_reason || null,
    payloadUuid: r.payload_uuid || null,
    expiresAt: iso(r.expires_at),
    consumedAt: iso(r.consumed_at),
    outcome: r.outcome || null,
  };
}

function eventFromRow(r) {
  return {
    needId: r.need_id,
    action: r.action,
    actor: r.actor_account,
    method: r.actor_method,
    details: r.details || null,
    at: iso(r.created_at),
  };
}

const DECISION_ACTION = { confirm: 'delivery_confirmed', dispute: 'delivery_disputed' };

function extractEvidenceHashes(bundle) {
  const list = bundle && Array.isArray(bundle.evidence_hashes) ? bundle.evidence_hashes : [];
  const seen = new Set();
  const out = [];
  for (const item of list) {
    const sha = item && typeof item.sha256 === 'string' ? item.sha256.trim().toLowerCase() : '';
    if (!/^[0-9a-f]{64}$/.test(sha) || seen.has(sha)) continue;
    seen.add(sha);
    out.push({ sha256: sha, kind: typeof item.kind === 'string' ? item.kind : 'evidence' });
  }
  return out;
}

function createMemoryDeliveryStore({ now = Date.now } = {}) {
  const escrows = new Map();
  const proofs = new Map();
  const evidenceHashes = new Map(); // sha256 -> { escrowId, proofId, kind }
  const requests = new Map();
  const locations = [];
  const events = [];
  let currentPayee = null;
  const clone = (v) => JSON.parse(JSON.stringify(v));
  const log = (needId, action, actor, method, details, nowMs) => events.push({ needId, action, actor, method, details: details || null, at: iso(nowMs) });

  return {
    kind: 'memory',
    bindCurrentPayee(readPayee) {
      currentPayee = typeof readPayee === 'function' ? readPayee : null;
    },
    async linkEscrow(record, nowMs = now()) {
      // Synchronous from this check through the write, so a claim cannot be released in between.
      const payee = currentPayee ? currentPayee(record.needId) : null;
      if (!payee || payee !== record.destination) return { conflict: 'escrow_wrong_vendor' };
      for (const e of escrows.values()) {
        if (e.owner === record.owner && e.sequence === record.sequence) return { conflict: 'escrow_already_linked' };
      }
      for (const e of escrows.values()) {
        if (e.needId === record.needId && (e.status === 'funded' || e.status === 'released')) return { conflict: 'need_already_funded' };
      }
      const stored = { matchMethod: 'destination_tag', createLedgerIndex: null, closeLedgerIndex: null, ...record,
        createdOnLedgerAt: iso(record.createdOnLedgerAt), status: 'funded', closeTxHash: null, releasedWithConfirmedProof: null, closedAt: null, linkedAt: iso(nowMs) };
      escrows.set(record.id, stored);
      log(record.needId, 'escrow_linked', record.owner, 'ledger', { escrowId: record.id, txHash: record.createTxHash, destinationTag: stored.destinationTag, matchMethod: stored.matchMethod }, nowMs);
      return clone(stored);
    },
    fundedEscrows() {
      return [...escrows.values()].filter((e) => e.status === 'funded').map(clone);
    },
    hasEscrowsForNeed(needId) {
      for (const e of escrows.values()) if (e.needId === needId) return true;
      return false;
    },
    async getEscrow(id) {
      const e = escrows.get(id);
      return e ? clone(e) : null;
    },
    async findEscrowByOwnerSequence(owner, sequence) {
      for (const e of escrows.values()) if (e.owner === owner && e.sequence === sequence) return clone(e);
      return null;
    },
    async listEscrowsByOwner(owner, { limit = 200 } = {}) {
      return [...escrows.values()].filter((e) => e.owner === owner)
        .sort((a, b) => Date.parse(b.linkedAt) - Date.parse(a.linkedAt)).slice(0, limit).map(clone);
    },
    async listEscrowsByDestination(destination, { limit = 200 } = {}) {
      return [...escrows.values()].filter((e) => e.destination === destination)
        .sort((a, b) => Date.parse(b.linkedAt) - Date.parse(a.linkedAt)).slice(0, limit).map(clone);
    },
    /** Every escrow paying this destination, without the analytics scan cap. */
    async listAllEscrowsByDestination(destination) {
      return [...escrows.values()].filter((e) => e.destination === destination).map(clone);
    },
    /** Every escrow owned (funded) by this account, without the listing cap. */
    async listAllEscrowsByOwner(owner) {
      return [...escrows.values()].filter((e) => e.owner === owner).map(clone);
    },
    async listEscrowsForNeeds(needIds) {
      const set = new Set(needIds);
      return [...escrows.values()].filter((e) => set.has(e.needId))
        .sort((a, b) => Date.parse(b.linkedAt) - Date.parse(a.linkedAt)).map(clone);
    },
    async listAllEscrowsForNeeds(needIds) {
      return this.listEscrowsForNeeds(needIds);
    },
    async closeEscrow(id, { status, closeTxHash, closedAt, closedBy, releasedWithConfirmedProof, closeLedgerIndex = null }, nowMs = now()) {
      const e = escrows.get(id);
      if (!e || e.status !== 'funded') return null;
      e.status = status;
      e.closeTxHash = closeTxHash;
      e.closeLedgerIndex = Number.isInteger(closeLedgerIndex) ? closeLedgerIndex : null;
      e.closedAt = iso(closedAt || nowMs);
      e.releasedWithConfirmedProof = status === 'released' ? releasedWithConfirmedProof === true : null;
      log(e.needId, status, closedBy || 'ledger', 'ledger', { escrowId: id, txHash: closeTxHash }, nowMs);
      return clone(e);
    },
    async findDuplicateEvidenceHash(escrowId, evidenceList) {
      const items = extractEvidenceHashes({ evidence_hashes: evidenceList });
      for (const item of items) {
        const existing = evidenceHashes.get(item.sha256);
        if (existing && existing.escrowId !== escrowId) {
          return { sha256: item.sha256, escrowId: existing.escrowId, proofId: existing.proofId };
        }
      }
      return null;
    },
    async createProof({ locationEvidence = null, ...record }, nowMs = now()) {
      for (const p of proofs.values()) if (p.bundleHash === record.bundleHash) throw new Error('duplicate bundle');
      const items = extractEvidenceHashes(record.bundle);
      for (const item of items) {
        const existing = evidenceHashes.get(item.sha256);
        if (existing && existing.escrowId !== record.escrowId) {
          return { conflict: 'duplicate_evidence_hash', sha256: item.sha256 };
        }
      }
      if (locationEvidence) locations.push(clone(locationEvidence));
      const stored = {
        ...record, status: 'awaiting_vendor', vendorSignature: null, submittedAt: null, decisionStatement: null,
        decisionSignature: null, decidedAt: null, decidedBy: null, disputeReason: null, releasePackage: null,
        expiresAt: iso(record.expiresAt), createdAt: iso(nowMs),
      };
      proofs.set(record.id, stored);
      for (const item of items) {
        evidenceHashes.set(item.sha256, { escrowId: record.escrowId, proofId: record.id, kind: item.kind });
      }
      return clone(stored);
    },
    async getProof(id) {
      const p = proofs.get(id);
      return p ? clone(p) : null;
    },
    async listProofsForEscrows(escrowIds) {
      const set = new Set(escrowIds);
      return [...proofs.values()].filter((p) => set.has(p.escrowId))
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt)).map(clone);
    },
    async listAllProofsForEscrows(escrowIds) {
      return this.listProofsForEscrows(escrowIds);
    },
    async expireProofs(nowMs = now()) {
      let n = 0;
      for (const p of proofs.values()) {
        if (Date.parse(p.expiresAt) > nowMs) continue;
        if (p.status === 'pending') {
          p.status = 'expired';
          log(p.needId, 'proof_expired', p.bundle.vendor_address, 'ledger', { proofId: p.id, bundleHash: p.bundleHash }, nowMs);
          n += 1;
        } else if (p.status === 'awaiting_vendor') {
          p.status = 'abandoned';
        }
      }
      return n;
    },
    async activateProof(id, vendorSignature, nowMs = now()) {
      const p = proofs.get(id);
      if (!p || p.status !== 'awaiting_vendor' || Date.parse(p.expiresAt) <= nowMs) return { conflict: 'proof_not_awaiting_signature' };
      for (const q of proofs.values()) {
        if (q.escrowId === p.escrowId && q.id !== id && LIVE_PROOF.includes(q.status)) return { conflict: 'gift_has_live_proof' };
      }
      p.status = 'pending';
      p.vendorSignature = vendorSignature;
      p.submittedAt = iso(nowMs);
      log(p.needId, 'proof_submitted', p.bundle.vendor_address, 'wallet', { proofId: id, escrowId: p.escrowId, bundleHash: p.bundleHash }, nowMs);
      return clone(p);
    },
    async decideProof(id, { decision, statement, signature, decidedBy, disputeReason = null, releasePackage = null }, nowMs = now()) {
      const p = proofs.get(id);
      if (!p || p.status !== 'pending' || Date.parse(p.expiresAt) <= nowMs) return { conflict: 'proof_not_pending' };
      p.status = decision === 'confirm' ? 'confirmed' : 'disputed';
      p.decisionStatement = statement;
      p.decisionSignature = signature;
      p.decidedAt = iso(nowMs);
      p.decidedBy = decidedBy;
      p.disputeReason = decision === 'dispute' ? disputeReason : null;
      p.releasePackage = decision === 'confirm' ? releasePackage : null;
      log(p.needId, DECISION_ACTION[decision], decidedBy, 'wallet', {
        proofId: id, escrowId: p.escrowId, bundleHash: p.bundleHash, ...(decision === 'dispute' ? { reason: disputeReason } : {}),
      }, nowMs);
      return clone(p);
    },
    async createSignatureRequest({ locationEvidence = null, ...record }) {
      const nowMs = now();
      if (locationEvidence) locations.push(clone(locationEvidence));
      for (const [key, r] of requests) if (Date.parse(r.expiresAt) < nowMs - 86_400_000) requests.delete(key);
      requests.set(record.id, { ...record, expiresAt: iso(record.expiresAt), consumedAt: null, outcome: null });
    },
    async getSignatureRequest(id) {
      const r = requests.get(id);
      return r ? clone(r) : null;
    },
    /** Internal review only (sealed records). Never wired to a public or charity route. */
    async listLocationEvidence(proofId) {
      return locations.filter((l) => l.proofId === proofId).map(clone);
    },
    async finishSignatureRequest(id, outcome, nowMs = now()) {
      const r = requests.get(id);
      if (!r || r.consumedAt) return false;
      r.consumedAt = iso(nowMs);
      r.outcome = outcome;
      return true;
    },
    /** Append one audit event (stage 5 donor flow: gift_requested). */
    async logNeedEvent(needId, action, actor, method, details, nowMs = now()) {
      log(needId, action, actor, method, details, nowMs);
    },
    async listEvents(needIds) {
      const set = new Set(needIds);
      return events.filter((e) => set.has(e.needId)).map(clone);
    },
  };
}

function createPgDeliveryStore({ pool } = {}) {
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
      try {
        await client.query('ROLLBACK');
      } catch (rollbackError) {
        throw new AggregateError([error, rollbackError], 'Delivery write and rollback both failed.');
      }
      throw error;
    } finally {
      client.release();
    }
  }
  const logEvent = (client, needId, action, actor, method, details, nowMs) => client.query(
    `INSERT INTO charity_need_events (need_id, action, actor_account, actor_method, details, created_at)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [needId, action, actor, method, details ? JSON.stringify(details) : null, iso(nowMs)]
  );
  const uniqueViolation = (error) => error && error.code === '23505';
  const insertLocation = (client, l) => client.query(
    `INSERT INTO delivery_location_evidence (id, proof_id, signature_request_id, role, consent_version, consent_accepted_at,
       sealed_data, sealed_nonce, sealed_auth_tag, recorded_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
    [l.id, l.proofId, l.signatureRequestId || null, l.role, l.consentVersion, l.consentAcceptedAt,
      Buffer.from(l.sealed.data, 'base64'), Buffer.from(l.sealed.nonce, 'base64'), Buffer.from(l.sealed.authTag, 'base64'), l.recordedAt]
  );

  return {
    kind: 'postgres',
    async linkEscrow(record, nowMs = Date.now()) {
      try {
        return await inTransaction(async (client) => {
          // Lock the need first. Release takes its advisory locks and then this row;
          // this transaction never waits for those advisory locks.
          const current = await client.query('SELECT vendor_address FROM charity_needs WHERE id = $1 FOR SHARE', [record.needId]);
          const payee = current.rows[0] && current.rows[0].vendor_address;
          if (!payee || payee !== record.destination) return { conflict: 'escrow_wrong_vendor' };
          const baseValues = [record.id, record.needId, record.owner, record.sequence, record.condition, record.destination,
            record.destinationTag, record.amountDrops, record.cancelAfter, record.finishAfter, record.createTxHash, iso(nowMs),
            record.matchMethod || 'destination_tag', Number.isInteger(record.createLedgerIndex) ? record.createLedgerIndex : null,
            iso(record.createdOnLedgerAt)];
          // Only write the shipping snapshot columns when a snapshot is supplied, so schemas that stop
          // before migration 028 (upgrade tests) keep working; NULL reads as domestic_express.
          const withShipping = record.shippingTier != null || record.shippingCutoffSeconds != null;
          const { rows } = await client.query(
            withShipping
              ? `INSERT INTO charity_need_escrows (id, need_id, escrow_owner, escrow_sequence, condition, destination,
                   destination_tag, amount_drops, cancel_after, finish_after, create_tx_hash, linked_at, match_method,
                   create_ledger_index, created_on_ledger_at, shipping_tier, shipping_cutoff_seconds)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17) RETURNING *`
              : `INSERT INTO charity_need_escrows (id, need_id, escrow_owner, escrow_sequence, condition, destination,
                   destination_tag, amount_drops, cancel_after, finish_after, create_tx_hash, linked_at, match_method,
                   create_ledger_index, created_on_ledger_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING *`,
            withShipping ? [...baseValues, record.shippingTier ?? null, record.shippingCutoffSeconds ?? null] : baseValues
          );
          await logEvent(client, record.needId, 'escrow_linked', record.owner, 'ledger',
            { escrowId: record.id, txHash: record.createTxHash, destinationTag: record.destinationTag, matchMethod: record.matchMethod || 'destination_tag' }, nowMs);
          return escrowFromRow(rows[0]);
        });
      } catch (error) {
        if (!uniqueViolation(error)) throw error;
        return { conflict: error.constraint === 'charity_need_escrows_one_live_idx' ? 'need_already_funded' : 'escrow_already_linked' };
      }
    },
    async getEscrow(id) {
      const { rows } = await getPool().query('SELECT * FROM charity_need_escrows WHERE id = $1', [id]);
      return rows[0] ? escrowFromRow(rows[0]) : null;
    },
    async listEscrowsByOwner(owner, { limit = 200 } = {}) {
      const { rows } = await getPool().query(
        'SELECT * FROM charity_need_escrows WHERE escrow_owner = $1 ORDER BY linked_at DESC, id LIMIT $2', [owner, limit]
      );
      return rows.map(escrowFromRow);
    },
    /** Every escrow owned (funded) by this account, without the listing cap. */
    async listAllEscrowsByOwner(owner) {
      const { rows } = await getPool().query(
        'SELECT * FROM charity_need_escrows WHERE escrow_owner = $1 ORDER BY linked_at DESC, id', [owner]
      );
      return rows.map(escrowFromRow);
    },
    async listEscrowsByDestination(destination, { limit = 200 } = {}) {
      const { rows } = await getPool().query(
        'SELECT * FROM charity_need_escrows WHERE destination = $1 ORDER BY linked_at DESC, id LIMIT $2', [destination, limit]
      );
      return rows.map(escrowFromRow);
    },
    async findEscrowByOwnerSequence(owner, sequence) {
      const { rows } = await getPool().query(
        'SELECT * FROM charity_need_escrows WHERE escrow_owner = $1 AND escrow_sequence = $2', [owner, sequence]
      );
      return rows[0] ? escrowFromRow(rows[0]) : null;
    },
    async listEscrowsForNeeds(needIds) {
      if (!needIds.length) return [];
      const { rows } = await getPool().query(
        'SELECT * FROM charity_need_escrows WHERE need_id = ANY($1::uuid[]) ORDER BY linked_at DESC LIMIT 500',
        [needIds]
      );
      return rows.map(escrowFromRow);
    },
    /** Every escrow for these needs, without the 500-row listing cap (records exports must be complete). */
    async listAllEscrowsForNeeds(needIds) {
      if (!needIds.length) return [];
      const { rows } = await getPool().query(
        'SELECT * FROM charity_need_escrows WHERE need_id = ANY($1::uuid[]) ORDER BY linked_at DESC, id',
        [needIds]
      );
      return rows.map(escrowFromRow);
    },
    async closeEscrow(id, { status, closeTxHash, closedAt, closedBy, releasedWithConfirmedProof, closeLedgerIndex = null }, nowMs = Date.now()) {
      return inTransaction(async (client) => {
        const { rows } = await client.query(
          `UPDATE charity_need_escrows SET status = $2, close_tx_hash = $3, closed_at = $4,
             released_with_confirmed_proof = CASE WHEN $2 = 'released' THEN $5::boolean END, close_ledger_index = $6
           WHERE id = $1 AND status = 'funded' RETURNING *`,
          [id, status, closeTxHash, iso(closedAt || nowMs), releasedWithConfirmedProof === true,
            Number.isInteger(closeLedgerIndex) ? closeLedgerIndex : null]
        );
        if (!rows[0]) return null;
        await logEvent(client, rows[0].need_id, status, closedBy || 'ledger', 'ledger', { escrowId: id, txHash: closeTxHash }, nowMs);
        return escrowFromRow(rows[0]);
      });
    },
    async findDuplicateEvidenceHash(escrowId, evidenceList) {
      const items = extractEvidenceHashes({ evidence_hashes: evidenceList });
      if (!items.length) return null;
      const hashes = items.map((i) => i.sha256);
      const { rows } = await getPool().query(
        'SELECT sha256, escrow_id, proof_id FROM delivery_evidence_hashes WHERE sha256 = ANY($1::char(64)[]) AND escrow_id <> $2 LIMIT 1',
        [hashes, escrowId]
      );
      return rows[0] ? { sha256: rows[0].sha256.trim(), escrowId: rows[0].escrow_id, proofId: rows[0].proof_id } : null;
    },
    async createProof({ locationEvidence = null, ...record }, nowMs = Date.now()) {
      const items = extractEvidenceHashes(record.bundle);
      try {
        return await inTransaction(async (client) => {
          if (items.length) {
            const hashes = items.map((i) => i.sha256);
            const dup = await client.query(
              'SELECT sha256, escrow_id FROM delivery_evidence_hashes WHERE sha256 = ANY($1::char(64)[]) AND escrow_id <> $2 LIMIT 1',
              [hashes, record.escrowId]
            );
            if (dup.rows[0]) return { conflict: 'duplicate_evidence_hash', sha256: dup.rows[0].sha256.trim() };
          }
          const { rows } = await client.query(
            `INSERT INTO charity_delivery_proofs (id, escrow_id, need_id, status, bundle, bundle_hash, receiver_address,
               vendor_statement, expires_at, created_at)
             VALUES ($1, $2, $3, 'awaiting_vendor', $4, $5, $6, $7, $8, $9) RETURNING *`,
            [record.id, record.escrowId, record.needId, JSON.stringify(record.bundle), record.bundleHash,
              record.receiverAddress, record.vendorStatement, iso(record.expiresAt), iso(nowMs)]
          );
          for (const item of items) {
            await client.query(
              `INSERT INTO delivery_evidence_hashes (sha256, escrow_id, proof_id, kind, recorded_at)
               VALUES ($1, $2, $3, $4, $5)
               ON CONFLICT (sha256) DO UPDATE SET proof_id = EXCLUDED.proof_id, recorded_at = EXCLUDED.recorded_at
               WHERE delivery_evidence_hashes.escrow_id = EXCLUDED.escrow_id`,
              [item.sha256, record.escrowId, record.id, item.kind, iso(nowMs)]
            );
          }
          if (locationEvidence) await insertLocation(client, locationEvidence);
          return proofFromRow(rows[0]);
        });
      } catch (error) {
        if (uniqueViolation(error)) return { conflict: 'duplicate_evidence_hash' };
        throw error;
      }
    },
    async getProof(id) {
      const { rows } = await getPool().query('SELECT * FROM charity_delivery_proofs WHERE id = $1', [id]);
      return rows[0] ? proofFromRow(rows[0]) : null;
    },
    async listProofsForEscrows(escrowIds) {
      if (!escrowIds.length) return [];
      const { rows } = await getPool().query(
        'SELECT * FROM charity_delivery_proofs WHERE escrow_id = ANY($1::uuid[]) ORDER BY created_at DESC LIMIT 1000',
        [escrowIds]
      );
      return rows.map(proofFromRow);
    },
    /** Every proof for these escrows, without the 1000-row listing cap. */
    async listAllProofsForEscrows(escrowIds) {
      if (!escrowIds.length) return [];
      const { rows } = await getPool().query(
        'SELECT * FROM charity_delivery_proofs WHERE escrow_id = ANY($1::uuid[]) ORDER BY created_at DESC, id',
        [escrowIds]
      );
      return rows.map(proofFromRow);
    },
    async expireProofs(nowMs = Date.now()) {
      return inTransaction(async (client) => {
        const { rows } = await client.query(
          `UPDATE charity_delivery_proofs SET status = 'expired'
           WHERE status = 'pending' AND expires_at <= $1 RETURNING id, need_id, bundle_hash, bundle`,
          [iso(nowMs)]
        );
        for (const r of rows) {
          await logEvent(client, r.need_id, 'proof_expired', r.bundle.vendor_address, 'ledger', { proofId: r.id, bundleHash: r.bundle_hash }, nowMs);
        }
        await client.query(
          "UPDATE charity_delivery_proofs SET status = 'abandoned' WHERE status = 'awaiting_vendor' AND expires_at <= $1",
          [iso(nowMs)]
        );
        return rows.length;
      });
    },
    async activateProof(id, vendorSignature, nowMs = Date.now()) {
      try {
        return await inTransaction(async (client) => {
          const { rows } = await client.query(
            `UPDATE charity_delivery_proofs SET status = 'pending', vendor_signature = $2, submitted_at = $3
             WHERE id = $1 AND status = 'awaiting_vendor' AND expires_at > $3 RETURNING *`,
            [id, JSON.stringify(vendorSignature), iso(nowMs)]
          );
          if (!rows[0]) return { conflict: 'proof_not_awaiting_signature' };
          const p = proofFromRow(rows[0]);
          await logEvent(client, p.needId, 'proof_submitted', p.bundle.vendor_address, 'wallet',
            { proofId: id, escrowId: p.escrowId, bundleHash: p.bundleHash }, nowMs);
          return p;
        });
      } catch (error) {
        if (uniqueViolation(error)) return { conflict: 'gift_has_live_proof' };
        throw error;
      }
    },
    async decideProof(id, { decision, statement, signature, decidedBy, disputeReason = null, releasePackage = null }, nowMs = Date.now()) {
      return inTransaction(async (client) => {
        const { rows } = await client.query(
          `UPDATE charity_delivery_proofs SET status = $2, decision_statement = $3, decision_signature = $4,
             decided_at = $5, decided_by = $6, dispute_reason = $7, release_package = $8
           WHERE id = $1 AND status = 'pending' AND expires_at > $5 RETURNING *`,
          [id, decision === 'confirm' ? 'confirmed' : 'disputed', statement, JSON.stringify(signature), iso(nowMs),
            decidedBy, decision === 'dispute' ? disputeReason : null,
            decision === 'confirm' && releasePackage ? JSON.stringify(releasePackage) : null]
        );
        if (!rows[0]) return { conflict: 'proof_not_pending' };
        const p = proofFromRow(rows[0]);
        await logEvent(client, p.needId, DECISION_ACTION[decision], decidedBy, 'wallet', {
          proofId: id, escrowId: p.escrowId, bundleHash: p.bundleHash, ...(decision === 'dispute' ? { reason: disputeReason } : {}),
        }, nowMs);
        return p;
      });
    },
    async createSignatureRequest({ locationEvidence = null, ...r }) {
      await inTransaction(async (client) => {
        await client.query(
          `INSERT INTO charity_signature_requests (id, purpose, proof_id, application_id, signer_address, secret_hash,
             statement, dispute_reason, payload_uuid, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
          [r.id, r.purpose, r.proofId, r.applicationId || null, r.signerAddress, r.secretHash, r.statement,
            r.disputeReason || null, r.payloadUuid || null, iso(r.expiresAt)]
        );
        if (locationEvidence) await insertLocation(client, locationEvidence);
      });
    },
    /** Internal review only (sealed records). Never wired to a public or charity route. */
    async listLocationEvidence(proofId) {
      const { rows } = await getPool().query('SELECT * FROM delivery_location_evidence WHERE proof_id = $1 ORDER BY recorded_at', [proofId]);
      return rows.map((x) => ({
        id: x.id, proofId: x.proof_id, signatureRequestId: x.signature_request_id, role: x.role,
        consentVersion: x.consent_version, consentAcceptedAt: iso(x.consent_accepted_at),
        sealed: { data: x.sealed_data.toString('base64'), nonce: x.sealed_nonce.toString('base64'), authTag: x.sealed_auth_tag.toString('base64') },
        recordedAt: iso(x.recorded_at),
      }));
    },
    async getSignatureRequest(id) {
      const { rows } = await getPool().query('SELECT * FROM charity_signature_requests WHERE id = $1', [id]);
      return rows[0] ? requestFromRow(rows[0]) : null;
    },
    async finishSignatureRequest(id, outcome, nowMs = Date.now()) {
      const { rowCount } = await getPool().query(
        'UPDATE charity_signature_requests SET consumed_at = $2, outcome = $3 WHERE id = $1 AND consumed_at IS NULL',
        [id, iso(nowMs), outcome]
      );
      return rowCount === 1;
    },
    async logNeedEvent(needId, action, actor, method, details, nowMs = Date.now()) {
      await logEvent(getPool(), needId, action, actor, method, details, nowMs);
    },
    async listEvents(needIds) {
      if (!needIds.length) return [];
      const { rows } = await getPool().query(
        `SELECT need_id, action, actor_account, actor_method, details, created_at FROM charity_need_events
         WHERE need_id = ANY($1::uuid[]) ORDER BY created_at, id LIMIT 2000`,
        [needIds]
      );
      return rows.map(eventFromRow);
    },
  };
}

function createDefaultDeliveryStore(env = process.env) {
  const url = typeof env.DATABASE_URL === 'string' ? env.DATABASE_URL.trim() : '';
  return url ? createPgDeliveryStore() : createMemoryDeliveryStore();
}

module.exports = { createMemoryDeliveryStore, createPgDeliveryStore, createDefaultDeliveryStore, LIVE_PROOF };
