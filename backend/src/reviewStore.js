'use strict';

/**
 * Persistence for the reviewer workflow: the append-only review trail
 * (application_review_events), re-screening flags on applications, and re-screen runs.
 * Two implementations with the same interface: Postgres (production) and memory (tests
 * and local runs without DATABASE_URL). Notes arrive already encrypted
 * ({ data, nonce, authTag } from applicationData.encryptPrivateData).
 */

const { Pool } = require('pg');
const { randomUUID } = require('node:crypto');

const EVENT_TYPES = new Set(['status_change', 'manual_check', 'screening', 'flag_raised', 'flag_cleared']);

function assertEvent(event) {
  if (!EVENT_TYPES.has(event.eventType)) throw new Error('invalid_event_type');
  if (typeof event.reviewerId !== 'string' || !event.reviewerId || event.reviewerId.length > 100) {
    throw new Error('invalid_reviewer_id');
  }
}

function presentRow(row) {
  return {
    id: String(row.id),
    applicationId: row.application_id,
    eventType: row.event_type,
    itemKey: row.item_key || null,
    result: row.result || null,
    fromStatus: row.from_status || null,
    toStatus: row.to_status || null,
    evidenceUrl: row.evidence_url || null,
    details: row.details || {},
    note: row.note_data ? { data: row.note_data, nonce: row.note_nonce, authTag: row.note_auth_tag } : null,
    reviewerId: row.reviewer_id,
    createdAt: new Date(row.created_at).toISOString(),
  };
}

function latestByItem(events) {
  const out = {};
  for (const e of events) {
    if (e.eventType === 'manual_check' && e.itemKey) out[e.itemKey] = e;
  }
  return out;
}

function screeningFrom(event) {
  if (!event) return null;
  return {
    createdAt: event.createdAt,
    reviewerId: event.reviewerId,
    reasons: event.details.reasons || [],
    datasetProblems: event.details.datasetProblems || [],
    checks: event.details.checks || {},
    eligible: event.details.eligible === true,
    details: event.details,
  };
}

function createMemoryReviewStore({ listVerifiedCharities = async () => [], now = Date.now } = {}) {
  const events = [];
  const state = new Map();
  const runs = [];
  let nextId = 1;
  const stateFor = (id) => {
    if (!state.has(id)) state.set(id, { flaggedAt: null, flagReasons: null, acceptedReasons: null, walletProofAt: null, walletProofAccount: null });
    return state.get(id);
  };
  return {
    kind: 'memory',
    async addEvent(applicationId, event) {
      assertEvent(event);
      const row = {
        id: nextId,
        application_id: applicationId,
        event_type: event.eventType,
        item_key: event.itemKey || null,
        result: event.result || null,
        from_status: event.fromStatus || null,
        to_status: event.toStatus || null,
        evidence_url: event.evidenceUrl || null,
        details: JSON.parse(JSON.stringify(event.details || {})),
        note_data: event.note?.data || null,
        note_nonce: event.note?.nonce || null,
        note_auth_tag: event.note?.authTag || null,
        reviewer_id: event.reviewerId,
        created_at: new Date(event.at ?? now()),
      };
      nextId += 1;
      events.push(row);
      return presentRow(row);
    },
    async listEvents(applicationId) {
      return events.filter((e) => e.application_id === applicationId).map(presentRow);
    },
    async latestManualChecks(applicationId) {
      return latestByItem(await this.listEvents(applicationId));
    },
    async latestScreening(applicationId) {
      const list = (await this.listEvents(applicationId)).filter((e) => e.eventType === 'screening');
      return screeningFrom(list.at(-1));
    },
    async getReviewState(applicationId) {
      return { ...stateFor(applicationId) };
    },
    async raiseFlag(applicationId, reasons, at = now()) {
      const s = stateFor(applicationId);
      if (s.flaggedAt) return false;
      s.flaggedAt = new Date(at).toISOString();
      s.flagReasons = [...reasons];
      return true;
    },
    async clearFlag(applicationId, acceptedReasons) {
      const s = stateFor(applicationId);
      s.flaggedAt = null;
      s.flagReasons = null;
      s.acceptedReasons = [...acceptedReasons];
      return true;
    },
    async recordWalletProof(applicationId, account, at = now()) {
      const s = stateFor(applicationId);
      s.walletProofAt = new Date(at).toISOString();
      s.walletProofAccount = account;
      return true;
    },
    async listVerifiedCharities() {
      return listVerifiedCharities();
    },
    async recordRescreenRun(run) {
      const row = { id: randomUUID(), ...run };
      runs.push(row);
      return row;
    },
    async latestRescreenRun() {
      return runs.at(-1) || null;
    },
  };
}

function createPgReviewStore({ pool } = {}) {
  let connectionPool = pool;
  function getPool() {
    if (connectionPool) return connectionPool;
    if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is not configured.');
    connectionPool = new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: process.env.DATABASE_SSL === 'false' ? false : { rejectUnauthorized: true },
      max: 4,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 5_000,
    });
    return connectionPool;
  }

  const SELECT_EVENTS = `SELECT id, application_id, event_type, item_key, result, from_status, to_status,
      evidence_url, details, note_data, note_nonce, note_auth_tag, reviewer_id, created_at
    FROM application_review_events`;

  return {
    kind: 'pg',
    getPool,
    async addEvent(applicationId, event) {
      assertEvent(event);
      const { rows } = await getPool().query(
        `INSERT INTO application_review_events
           (application_id, event_type, item_key, result, from_status, to_status, evidence_url,
            details, note_data, note_nonce, note_auth_tag, reviewer_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         RETURNING id, application_id, event_type, item_key, result, from_status, to_status,
           evidence_url, details, note_data, note_nonce, note_auth_tag, reviewer_id, created_at`,
        [
          applicationId,
          event.eventType,
          event.itemKey || null,
          event.result || null,
          event.fromStatus || null,
          event.toStatus || null,
          event.evidenceUrl || null,
          event.details || {},
          event.note?.data || null,
          event.note?.nonce || null,
          event.note?.authTag || null,
          event.reviewerId,
        ]
      );
      return presentRow(rows[0]);
    },
    async listEvents(applicationId) {
      const { rows } = await getPool().query(
        `${SELECT_EVENTS} WHERE application_id = $1 ORDER BY created_at, id LIMIT 1000`,
        [applicationId]
      );
      return rows.map(presentRow);
    },
    async latestManualChecks(applicationId) {
      const { rows } = await getPool().query(
        `SELECT DISTINCT ON (item_key) id, application_id, event_type, item_key, result, from_status, to_status,
           evidence_url, details, note_data, note_nonce, note_auth_tag, reviewer_id, created_at
         FROM application_review_events
         WHERE application_id = $1 AND event_type = 'manual_check'
         ORDER BY item_key, created_at DESC, id DESC`,
        [applicationId]
      );
      return Object.fromEntries(rows.map((r) => [r.item_key, presentRow(r)]));
    },
    async latestScreening(applicationId) {
      const { rows } = await getPool().query(
        `${SELECT_EVENTS} WHERE application_id = $1 AND event_type = 'screening'
         ORDER BY created_at DESC, id DESC LIMIT 1`,
        [applicationId]
      );
      return screeningFrom(rows[0] ? presentRow(rows[0]) : null);
    },
    async getReviewState(applicationId) {
      const { rows } = await getPool().query(
        `SELECT flagged_at, flag_reasons, accepted_screening_reasons, wallet_proof_at, wallet_proof_account
         FROM applications WHERE id = $1`,
        [applicationId]
      );
      const r = rows[0];
      if (!r) return null;
      return {
        flaggedAt: r.flagged_at ? new Date(r.flagged_at).toISOString() : null,
        flagReasons: r.flag_reasons || null,
        acceptedReasons: r.accepted_screening_reasons || null,
        walletProofAt: r.wallet_proof_at ? new Date(r.wallet_proof_at).toISOString() : null,
        walletProofAccount: r.wallet_proof_account || null,
      };
    },
    async raiseFlag(applicationId, reasons, at = Date.now()) {
      const { rowCount } = await getPool().query(
        `UPDATE applications SET flagged_at = $2, flag_reasons = $3
         WHERE id = $1 AND flagged_at IS NULL`,
        [applicationId, new Date(at), JSON.stringify(reasons)]
      );
      return rowCount === 1;
    },
    async clearFlag(applicationId, acceptedReasons) {
      const { rowCount } = await getPool().query(
        `UPDATE applications SET flagged_at = NULL, flag_reasons = NULL, accepted_screening_reasons = $2
         WHERE id = $1`,
        [applicationId, JSON.stringify(acceptedReasons)]
      );
      return rowCount === 1;
    },
    async recordWalletProof(applicationId, account, at = Date.now()) {
      const { rowCount } = await getPool().query(
        'UPDATE applications SET wallet_proof_at = $2, wallet_proof_account = $3 WHERE id = $1',
        [applicationId, new Date(at), account]
      );
      return rowCount === 1;
    },
    async listVerifiedCharities() {
      const { rows } = await getPool().query(
        `SELECT id, kind, status, private_data, private_nonce, private_auth_tag
         FROM applications WHERE kind = 'charity' AND status = 'verified'
         ORDER BY created_at LIMIT 10000`
      );
      return rows;
    },
    async recordRescreenRun(run) {
      const id = randomUUID();
      await getPool().query(
        `INSERT INTO registry_rescreen_runs (id, trigger, status, run_at, counts, dataset_problems)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [id, run.trigger, run.status, new Date(run.runAt), run.counts || {}, JSON.stringify(run.datasetProblems || [])]
      );
      return { id, ...run };
    },
    async latestRescreenRun() {
      const { rows } = await getPool().query(
        `SELECT id, trigger, status, run_at, counts, dataset_problems FROM registry_rescreen_runs
         ORDER BY run_at DESC LIMIT 1`
      );
      const r = rows[0];
      return r ? {
        id: r.id, trigger: r.trigger, status: r.status, runAt: new Date(r.run_at).toISOString(), counts: r.counts, datasetProblems: r.dataset_problems,
      } : null;
    },
  };
}

function createDefaultReviewStore(env = process.env, options = {}) {
  return env.DATABASE_URL ? createPgReviewStore(options) : createMemoryReviewStore(options);
}

module.exports = {
  createMemoryReviewStore,
  createPgReviewStore,
  createDefaultReviewStore,
};
