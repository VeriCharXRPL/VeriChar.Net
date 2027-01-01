'use strict';

/**
 * Persistence for Phase 2 care vouchers (zero PHI; migration 017). Two stores, one interface:
 *   createMemoryCareStore()          single-process Maps (local dev, tests)
 *   createPgCareStore({ pool })      Postgres (migrations/017_medical_care_vouchers.sql)
 *
 * Records are camelCase. Nothing here stores a patient, a beneficiary, a visit date, a code
 * plaintext, a photo, a file, or a location: voucher ids are random UUIDv4s, redemptions keep
 * the ISO week (a Monday) only, and attestations are fixed-template text.
 *
 * Interface:
 *   getClinician(id) / getClinicianByAccount(accountId) / getClinicianByPayee(address)
 *   saveClinician(record, nowMs)                    -> clinician | { conflict }
 *   upsertLicense(record) / listLicenses(clinicianId)
 *   recordScreening(record, nowMs) / latestScreening(clinicianId, dataset)
 *   createBlock(block, vouchers)                    -> block | { conflict }
 *   getBlock(needId) (with counts) / listBlocksForClinician(clinicianId) / isCareNeed(needId)
 *   getVoucher(voucherId)
 *   redeemVoucher(voucherId, needId, week, nowMs)   -> { ok: true } | { conflict }
 *   listRedeemedVoucherIds(needId)
 *   createAttestation(record)                       -> attestation | { conflict }
 *   getAttestation(id) / getLiveAttestation(needId)
 *   activateAttestation(id, { signature, signerPublicKey, proofId }, nowMs) -> attestation | { conflict }
 *   setAttestationStatus(id, fromStatuses, toStatus, { disputeReason }) -> attestation | { conflict }
 *   expireAttestations(nowMs)
 */

const { Pool } = require('pg');

const LIVE = Object.freeze(['awaiting_signature', 'pending', 'confirmed', 'disputed']);
const iso = (v) => (v == null ? null : new Date(v).toISOString());
const day = (v) => (v == null ? null : (v instanceof Date ? v.toISOString().slice(0, 10) : String(v).slice(0, 10)));
const clone = (v) => (v == null ? v : structuredClone(v));

function clinicianFromRow(r) {
  return {
    id: r.id, accountId: r.account_id, payeeAddress: r.payee_address, npi: r.npi, npiType: r.npi_type,
    displayName: r.display_name, legalNameEnc: r.legal_name_enc, practiceState: r.practice_state,
    taxonomyCodes: r.taxonomy_codes, preferredPayoutMethod: r.preferred_payout_method,
    relatedPartyAttestedAt: iso(r.related_party_attested_at), noDoubleBillingAttestedAt: iso(r.no_double_billing_attested_at),
    createdAt: iso(r.created_at), updatedAt: iso(r.updated_at),
  };
}
function licenseFromRow(r) {
  return {
    id: r.id, clinicianId: r.clinician_id, state: r.state, profession: r.profession, licenseNumberEnc: r.license_number_enc,
    licenseNumberHash: r.license_number_hash, status: r.status, expiresOn: day(r.expires_on), verifiedBy: r.verified_by,
    verifiedAt: iso(r.verified_at), sourceUrl: r.source_url, evidenceSha256: r.evidence_sha256,
  };
}
function screeningFromRow(r) {
  return { id: r.id, clinicianId: r.clinician_id, dataset: r.dataset, outcome: r.outcome, datasetSyncId: r.dataset_sync_id,
    checkedAt: iso(r.checked_at), reviewedBy: r.reviewed_by, reasonCode: r.reason_code };
}
function blockFromRow(r) {
  return {
    needId: r.need_id, clinicianId: r.clinician_id, serviceCategory: r.service_category, serviceState: r.service_state,
    voucherCount: Number(r.voucher_count), capUsdCentsPerVoucher: Number(r.cap_usd_cents_per_voucher),
    beneficiaryCriteriaSha256: r.beneficiary_criteria_sha256 || null, createdWeek: day(r.created_week),
    ...(r.redeemed !== undefined ? { counts: { issued: Number(r.issued), redeemed: Number(r.redeemed), void: Number(r.voided) } } : {}),
  };
}
function voucherFromRow(r) {
  return { voucherId: r.voucher_id, needId: r.need_id, commitment: r.commitment, status: r.status, expiresAt: iso(r.expires_at), redeemedWeek: day(r.redeemed_week) };
}
function attestationFromRow(r) {
  return {
    id: r.id, needId: r.need_id, escrowId: r.escrow_id, proofId: r.proof_id || null, status: r.status,
    statementTemplate: r.statement_template, attestationText: r.attestation_text, attestationSha256: r.attestation_sha256,
    bundle: r.bundle, bundleHash: r.bundle_hash, signerAddress: r.signer_address, signature: r.signature || null,
    signerPublicKey: r.signer_public_key || null, redeemedCount: Number(r.redeemed_count), attestedWeek: day(r.attested_week),
    signingExpiresAt: iso(r.signing_expires_at), disputeReason: r.dispute_reason || null,
    noDoubleBillingCertified: r.no_double_billing_certified, noRelatedPartyCertified: r.no_related_party_certified,
  };
}

// ---------------------------------------------------------------- memory

function createMemoryCareStore({ now = Date.now } = {}) {
  const clinicians = new Map();
  const licenses = new Map();
  const screenings = [];
  const blocks = new Map();
  const vouchers = new Map();
  const attestations = new Map();

  const find = (pred) => { for (const c of clinicians.values()) if (pred(c)) return clone(c); return null; };
  const counts = (needId) => {
    const c = { issued: 0, redeemed: 0, void: 0 };
    for (const v of vouchers.values()) if (v.needId === needId) c[v.status] += 1;
    return c;
  };

  return {
    kind: 'memory',
    async getClinician(id) { return clone(clinicians.get(id) || null); },
    async getClinicianByAccount(accountId) { return find((c) => c.accountId === accountId); },
    async getClinicianByPayee(address) { return find((c) => c.payeeAddress === address); },
    async saveClinician(record, nowMs = now()) {
      const existing = [...clinicians.values()].find((c) => c.accountId === record.accountId);
      for (const c of clinicians.values()) {
        if (c.accountId === record.accountId) continue;
        if (c.npi === record.npi) return { conflict: 'npi_already_registered' };
        if (c.payeeAddress === record.payeeAddress) return { conflict: 'payee_already_registered' };
      }
      const at = iso(nowMs);
      const stored = existing
        ? { ...existing, ...record, id: existing.id, payeeAddress: existing.payeeAddress, createdAt: existing.createdAt, updatedAt: at }
        : { preferredPayoutMethod: 'bank_offramp', ...record, createdAt: at, updatedAt: at };
      clinicians.set(stored.id, stored);
      return clone(stored);
    },
    async upsertLicense(record) {
      const existing = [...licenses.values()].find((l) => l.clinicianId === record.clinicianId && l.state === record.state && l.profession === record.profession);
      const stored = { ...record, id: existing ? existing.id : record.id };
      licenses.set(stored.id, stored);
      return clone(stored);
    },
    async listLicenses(clinicianId) { return [...licenses.values()].filter((l) => l.clinicianId === clinicianId).map(clone); },
    async recordScreening(record, nowMs = now()) {
      const stored = { reviewedBy: null, reasonCode: null, datasetSyncId: null, ...record, checkedAt: iso(nowMs) };
      screenings.push(stored);
      return clone(stored);
    },
    async latestScreening(clinicianId, dataset) {
      const mine = screenings.filter((s) => s.clinicianId === clinicianId && s.dataset === dataset);
      return clone(mine.at(-1) || null);
    },
    async createBlock(block, list) {
      if (blocks.has(block.needId)) return { conflict: 'block_exists' };
      for (const v of list) {
        if (vouchers.has(v.voucherId)) return { conflict: 'voucher_conflict' };
        for (const w of vouchers.values()) if (w.commitment === v.commitment) return { conflict: 'voucher_conflict' };
      }
      blocks.set(block.needId, { beneficiaryCriteriaSha256: null, ...block });
      for (const v of list) vouchers.set(v.voucherId, { ...v, needId: block.needId, status: 'issued', redeemedWeek: null, expiresAt: iso(v.expiresAt) });
      return { ...clone(blocks.get(block.needId)), counts: counts(block.needId) };
    },
    async getBlock(needId) {
      const b = blocks.get(needId);
      return b ? { ...clone(b), counts: counts(needId) } : null;
    },
    async listBlocksForClinician(clinicianId) {
      return [...blocks.values()].filter((b) => b.clinicianId === clinicianId).map((b) => ({ ...clone(b), counts: counts(b.needId) }));
    },
    async isCareNeed(needId) { return blocks.has(needId); },
    hasCareVouchersForNeed(needId) { return blocks.has(needId); },
    async getVoucher(voucherId) { return clone(vouchers.get(voucherId) || null); },
    async redeemVoucher(voucherId, needId, week, nowMs = now()) {
      const v = vouchers.get(voucherId);
      if (!v || v.needId !== needId) return { conflict: 'voucher_not_found' };
      if (v.status === 'redeemed') return { conflict: 'voucher_already_redeemed' };
      if (v.status !== 'issued') return { conflict: 'voucher_void' };
      if (Date.parse(v.expiresAt) <= nowMs) return { conflict: 'voucher_expired' };
      v.status = 'redeemed';
      v.redeemedWeek = week;
      return { ok: true };
    },
    async listRedeemedVoucherIds(needId) {
      return [...vouchers.values()].filter((v) => v.needId === needId && v.status === 'redeemed').map((v) => v.voucherId).sort();
    },
    async createAttestation(record) {
      for (const a of attestations.values()) {
        if (a.needId === record.needId && LIVE.includes(a.status)) return { conflict: 'attestation_exists' };
      }
      const stored = { proofId: null, signature: null, signerPublicKey: null, disputeReason: null, ...record, status: 'awaiting_signature' };
      attestations.set(record.id, stored);
      return clone(stored);
    },
    async getAttestation(id) { return clone(attestations.get(id) || null); },
    async getLiveAttestation(needId) {
      for (const a of attestations.values()) if (a.needId === needId && LIVE.includes(a.status)) return clone(a);
      return null;
    },
    async activateAttestation(id, { signature, signerPublicKey, proofId }, nowMs = now()) {
      const a = attestations.get(id);
      if (!a || a.status !== 'awaiting_signature') return { conflict: 'attestation_not_awaiting_signature' };
      if (Date.parse(a.signingExpiresAt) <= nowMs) { a.status = 'abandoned'; return { conflict: 'attestation_signing_expired' }; }
      Object.assign(a, { status: 'pending', signature, signerPublicKey, proofId });
      return clone(a);
    },
    async setAttestationStatus(id, from, to, { disputeReason = null } = {}) {
      const a = attestations.get(id);
      if (!a || !from.includes(a.status)) return { conflict: 'attestation_state_changed' };
      a.status = to;
      a.disputeReason = to === 'disputed' ? disputeReason : null;
      return clone(a);
    },
    async expireAttestations(nowMs = now()) {
      let n = 0;
      for (const a of attestations.values()) {
        if (a.status === 'awaiting_signature' && Date.parse(a.signingExpiresAt) <= nowMs) { a.status = 'abandoned'; n += 1; }
      }
      return n;
    },
    async close() {},
  };
}

// ---------------------------------------------------------------- Postgres

const BLOCK_SELECT = 'SELECT b.*, '
  + "(SELECT count(*) FROM care_voucher_commitments v WHERE v.need_id = b.need_id AND v.status = 'issued') AS issued, "
  + "(SELECT count(*) FROM care_voucher_commitments v WHERE v.need_id = b.need_id AND v.status = 'redeemed') AS redeemed, "
  + "(SELECT count(*) FROM care_voucher_commitments v WHERE v.need_id = b.need_id AND v.status = 'void') AS voided "
  + 'FROM care_voucher_blocks b';

function createPgCareStore({ pool, getPool: poolFn = null, connectionString } = {}) {
  let ownPool = null;
  const getPool = () => {
    if (poolFn) return poolFn();
    if (pool) return pool;
    if (!ownPool) ownPool = new Pool({ connectionString });
    return ownPool;
  };
  const unique = (e) => e && e.code === '23505';
  async function inTransaction(fn) {
    const client = await getPool().connect();
    try {
      await client.query('BEGIN');
      const out = await fn(client);
      await client.query('COMMIT');
      return out;
    } catch (error) {
      try { await client.query('ROLLBACK'); } catch { /* already failed */ }
      throw error;
    } finally {
      client.release();
    }
  }
  const one = async (sql, params, map) => {
    const { rows } = await getPool().query(sql, params);
    return rows[0] ? map(rows[0]) : null;
  };

  return {
    kind: 'postgres',
    getPool,
    getClinician: (id) => one('SELECT * FROM clinician_profiles WHERE id = $1', [id], clinicianFromRow),
    getClinicianByAccount: (accountId) => one('SELECT * FROM clinician_profiles WHERE account_id = $1', [accountId], clinicianFromRow),
    getClinicianByPayee: (address) => one('SELECT * FROM clinician_profiles WHERE payee_address = $1', [address], clinicianFromRow),
    async saveClinician(r, nowMs = Date.now()) {
      try {
        const { rows } = await getPool().query(
          'INSERT INTO clinician_profiles (id, account_id, payee_address, npi, npi_type, display_name, legal_name_enc, practice_state, '
          + 'taxonomy_codes, preferred_payout_method, related_party_attested_at, no_double_billing_attested_at, created_at, updated_at) '
          + "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, COALESCE($10, 'bank_offramp'), $11, $12, $13, $13) "
          + 'ON CONFLICT (account_id) DO UPDATE SET npi = EXCLUDED.npi, npi_type = EXCLUDED.npi_type, display_name = EXCLUDED.display_name, '
          + 'legal_name_enc = EXCLUDED.legal_name_enc, practice_state = EXCLUDED.practice_state, taxonomy_codes = EXCLUDED.taxonomy_codes, '
          + 'preferred_payout_method = EXCLUDED.preferred_payout_method, related_party_attested_at = EXCLUDED.related_party_attested_at, '
          + 'no_double_billing_attested_at = EXCLUDED.no_double_billing_attested_at, updated_at = EXCLUDED.updated_at RETURNING *',
          [r.id, r.accountId, r.payeeAddress, r.npi, r.npiType, r.displayName, JSON.stringify(r.legalNameEnc), r.practiceState,
            r.taxonomyCodes, r.preferredPayoutMethod || null, iso(r.relatedPartyAttestedAt), iso(r.noDoubleBillingAttestedAt), iso(nowMs)]
        );
        return clinicianFromRow(rows[0]);
      } catch (error) {
        if (unique(error)) return { conflict: /npi/.test(error.constraint || '') ? 'npi_already_registered' : 'payee_already_registered' };
        throw error;
      }
    },
    async upsertLicense(r) {
      const { rows } = await getPool().query(
        'INSERT INTO clinician_licenses (id, clinician_id, state, profession, license_number_enc, license_number_hash, status, expires_on, '
        + 'verified_by, verified_at, source_url, evidence_sha256) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) '
        + 'ON CONFLICT (clinician_id, state, profession) DO UPDATE SET license_number_enc = EXCLUDED.license_number_enc, '
        + 'license_number_hash = EXCLUDED.license_number_hash, status = EXCLUDED.status, expires_on = EXCLUDED.expires_on, '
        + 'verified_by = EXCLUDED.verified_by, verified_at = EXCLUDED.verified_at, source_url = EXCLUDED.source_url, '
        + 'evidence_sha256 = EXCLUDED.evidence_sha256 RETURNING *',
        [r.id, r.clinicianId, r.state, r.profession, JSON.stringify(r.licenseNumberEnc), r.licenseNumberHash, r.status, r.expiresOn,
          r.verifiedBy, iso(r.verifiedAt), r.sourceUrl, r.evidenceSha256]
      );
      return licenseFromRow(rows[0]);
    },
    async listLicenses(clinicianId) {
      const { rows } = await getPool().query('SELECT * FROM clinician_licenses WHERE clinician_id = $1 ORDER BY state, profession', [clinicianId]);
      return rows.map(licenseFromRow);
    },
    async recordScreening(r, nowMs = Date.now()) {
      const { rows } = await getPool().query(
        'INSERT INTO clinician_screening_results (id, clinician_id, dataset, outcome, dataset_sync_id, checked_at, reviewed_by, reason_code) '
        + 'VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING *',
        [r.id, r.clinicianId, r.dataset, r.outcome, r.datasetSyncId || null, iso(nowMs), r.reviewedBy || null, r.reasonCode || null]
      );
      return screeningFromRow(rows[0]);
    },
    latestScreening: (clinicianId, dataset) => one(
      'SELECT * FROM clinician_screening_results WHERE clinician_id = $1 AND dataset = $2 ORDER BY checked_at DESC, id DESC LIMIT 1',
      [clinicianId, dataset], screeningFromRow
    ),
    async createBlock(b, list) {
      try {
        return await inTransaction(async (client) => {
          await client.query(
            'INSERT INTO care_voucher_blocks (need_id, clinician_id, service_category, service_state, voucher_count, cap_usd_cents_per_voucher, '
            + 'beneficiary_criteria_sha256, created_week) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)',
            [b.needId, b.clinicianId, b.serviceCategory, b.serviceState, b.voucherCount, b.capUsdCentsPerVoucher, b.beneficiaryCriteriaSha256 || null, b.createdWeek]
          );
          for (const v of list) {
            await client.query(
              'INSERT INTO care_voucher_commitments (voucher_id, need_id, commitment, status, expires_at) VALUES ($1, $2, $3, \'issued\', $4)',
              [v.voucherId, b.needId, v.commitment, iso(v.expiresAt)]
            );
          }
          // Re-touch the need so the migration-017 trigger stamps the fixed public template text.
          await client.query('UPDATE charity_needs SET updated_at = updated_at WHERE id = $1', [b.needId]);
          const { rows } = await client.query(BLOCK_SELECT + ' WHERE b.need_id = $1', [b.needId]);
          return blockFromRow(rows[0]);
        });
      } catch (error) {
        if (unique(error)) return { conflict: error.table === 'care_voucher_blocks' ? 'block_exists' : 'voucher_conflict' };
        throw error;
      }
    },
    getBlock: (needId) => one(BLOCK_SELECT + ' WHERE b.need_id = $1', [needId], blockFromRow),
    async listBlocksForClinician(clinicianId) {
      const { rows } = await getPool().query(BLOCK_SELECT + ' WHERE b.clinician_id = $1 ORDER BY b.created_week DESC LIMIT 200', [clinicianId]);
      return rows.map(blockFromRow);
    },
    async isCareNeed(needId) {
      const { rows } = await getPool().query('SELECT 1 FROM care_voucher_blocks WHERE need_id = $1', [needId]);
      return rows.length > 0;
    },
    getVoucher: (voucherId) => one('SELECT * FROM care_voucher_commitments WHERE voucher_id = $1', [voucherId], voucherFromRow),
    async redeemVoucher(voucherId, needId, week, nowMs = Date.now()) {
      const { rows } = await getPool().query(
        "UPDATE care_voucher_commitments SET status = 'redeemed', redeemed_week = $3 "
        + "WHERE voucher_id = $1 AND need_id = $2 AND status = 'issued' AND expires_at > $4 RETURNING voucher_id",
        [voucherId, needId, week, iso(nowMs)]
      );
      if (rows[0]) return { ok: true };
      const v = await one('SELECT * FROM care_voucher_commitments WHERE voucher_id = $1', [voucherId], voucherFromRow);
      if (!v || v.needId !== needId) return { conflict: 'voucher_not_found' };
      if (v.status === 'redeemed') return { conflict: 'voucher_already_redeemed' };
      if (v.status !== 'issued') return { conflict: 'voucher_void' };
      return { conflict: 'voucher_expired' };
    },
    async listRedeemedVoucherIds(needId) {
      const { rows } = await getPool().query(
        "SELECT voucher_id FROM care_voucher_commitments WHERE need_id = $1 AND status = 'redeemed' ORDER BY voucher_id", [needId]
      );
      return rows.map((r) => r.voucher_id);
    },
    async createAttestation(r) {
      try {
        const { rows } = await getPool().query(
          'INSERT INTO care_completion_attestations (id, need_id, escrow_id, status, statement_template, attestation_text, attestation_sha256, '
          + 'bundle, bundle_hash, signer_address, redeemed_count, attested_week, signing_expires_at, no_double_billing_certified, no_related_party_certified) '
          + "VALUES ($1, $2, $3, 'awaiting_signature', $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) RETURNING *",
          [r.id, r.needId, r.escrowId, r.statementTemplate, r.attestationText, r.attestationSha256, JSON.stringify(r.bundle), r.bundleHash,
            r.signerAddress, r.redeemedCount, r.attestedWeek, iso(r.signingExpiresAt), r.noDoubleBillingCertified, r.noRelatedPartyCertified]
        );
        return attestationFromRow(rows[0]);
      } catch (error) {
        if (unique(error)) return { conflict: 'attestation_exists' };
        throw error;
      }
    },
    getAttestation: (id) => one('SELECT * FROM care_completion_attestations WHERE id = $1', [id], attestationFromRow),
    getLiveAttestation: (needId) => one(
      "SELECT * FROM care_completion_attestations WHERE need_id = $1 AND status IN ('awaiting_signature', 'pending', 'confirmed', 'disputed')",
      [needId], attestationFromRow
    ),
    async activateAttestation(id, { signature, signerPublicKey, proofId }, nowMs = Date.now()) {
      const { rows } = await getPool().query(
        "UPDATE care_completion_attestations SET status = 'pending', signature = $2, signer_public_key = $3, proof_id = $4 "
        + "WHERE id = $1 AND status = 'awaiting_signature' AND signing_expires_at > $5 RETURNING *",
        [id, signature, signerPublicKey, proofId, iso(nowMs)]
      );
      if (rows[0]) return attestationFromRow(rows[0]);
      await getPool().query(
        "UPDATE care_completion_attestations SET status = 'abandoned' WHERE id = $1 AND status = 'awaiting_signature' AND signing_expires_at <= $2",
        [id, iso(nowMs)]
      );
      return { conflict: 'attestation_not_awaiting_signature' };
    },
    async setAttestationStatus(id, from, to, { disputeReason = null } = {}) {
      const { rows } = await getPool().query(
        'UPDATE care_completion_attestations SET status = $3, dispute_reason = $4 WHERE id = $1 AND status = ANY($2::text[]) RETURNING *',
        [id, from, to, to === 'disputed' ? disputeReason : null]
      );
      return rows[0] ? attestationFromRow(rows[0]) : { conflict: 'attestation_state_changed' };
    },
    async expireAttestations(nowMs = Date.now()) {
      const { rowCount } = await getPool().query(
        "UPDATE care_completion_attestations SET status = 'abandoned' WHERE status = 'awaiting_signature' AND signing_expires_at <= $1",
        [iso(nowMs)]
      );
      return rowCount;
    },
    async close() { if (ownPool) await ownPool.end(); },
  };
}

/** Postgres when DATABASE_URL is set, memory otherwise (local runs; Testnet only). */
function createDefaultCareStore(env = process.env, { pool } = {}) {
  if (pool) return createPgCareStore({ pool });
  if (env.DATABASE_URL) return createPgCareStore({ connectionString: env.DATABASE_URL });
  return createMemoryCareStore();
}

module.exports = { createMemoryCareStore, createPgCareStore, createDefaultCareStore, LIVE_ATTESTATION_STATUSES: LIVE };
