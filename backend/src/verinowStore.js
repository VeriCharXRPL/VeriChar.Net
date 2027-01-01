'use strict';

/**
 * Persistence for VeriNow emergency relief (migration 030). Two stores, one interface:
 *   createMemoryVeriNowStore()                single-process Maps (local dev, tests)
 *   createPgVeriNowStore({ pool | getPool })  Postgres (migrations/030_verinow_relief.sql)
 *
 * Mirrors careStore.js cleanly. Records are camelCase. Zero custody: stores only applicant
 * verification state and relief need metadata linked 1:1 to shared charity_needs rows.
 */

const { Pool } = require('pg');
const { encryptPrivateData, decryptPrivateData } = require('./applicationData');

const iso = (v) => (v == null ? null : new Date(v).toISOString());
const clone = (v) => (v == null ? v : structuredClone(v));

function applicantFromRow(r) {
  return {
    id: r.id,
    applicantType: r.applicant_type,
    applicantKind: r.applicant_kind,
    organizationName: r.organization_name,
    jurisdiction: r.jurisdiction,
    xrplAddress: r.xrpl_address,
    applicationId: r.application_id || null,
    status: r.status,
    publicRecord: {
      source: r.public_record_source,
      matchResult: r.public_record_match,
      recordId: r.public_record_id,
      officialDomain: r.public_record_official_domain,
      ...(r.public_record_source_url ? { sourceUrl: r.public_record_source_url } : {}),
      ...(r.applicant_kind === 'charity' ? {
        ein: r.ein || null,
        subsectionCode: r.subsection_code || null,
        revoked: Boolean(r.revoked),
      } : {}),
    },
    officialEmail: {
      address: r.official_email,
      verified: Boolean(r.official_email_verified),
      method: r.official_email_method || null,
      verifiedAt: iso(r.official_email_verified_at),
    },
    emailChallengeHash: r.email_challenge_hash || null,
    emailChallengeExpiresAt: iso(r.email_challenge_expires_at),
    onboarding: {
      status: r.onboarding_status,
    },
    sanctionsScreening: {
      result: r.sanctions_result,
      screenedAt: iso(r.sanctions_screened_at),
    },
    allowedCategories: Array.isArray(r.allowed_categories) ? [...r.allowed_categories] : [],
    verifiedBy: r.verified_by || null,
    verifiedAt: iso(r.verified_at),
    rejectionReason: r.rejection_reason || null,
    createdAt: iso(r.created_at),
    updatedAt: iso(r.updated_at),
  };
}

function reliefNeedFromRow(r) {
  return {
    needId: r.need_id,
    applicantId: r.applicant_id,
    reliefCategory: r.relief_category,
    incidentName: r.incident_name,
    incidentCode: r.incident_code || null,
    jurisdiction: r.jurisdiction,
    urgency: r.urgency,
    createdAt: iso(r.created_at),
    updatedAt: iso(r.updated_at),
  };
}

function pgConflict(err) {
  if (!err || err.code !== '23505') return null;
  const c = err.constraint || '';
  if (c.includes('xrpl_address')) return 'applicant_address_taken';
  if (c.includes('verinow_relief_needs_pkey')) return 'relief_need_exists';
  return 'conflict';
}


/**
 * The anchor application row a verified relief applicant owns. private_data is sealed with the
 * same AES-256-GCM application-data key and JSON shape charity applications use, so the shared
 * donor / custody path can read the applicant's linked XRPL wallet (charityWallet).
 */
function sealAnchorPrivateData(applicant, anchorId) {
  return encryptPrivateData({
    organizationName: applicant.organizationName,
    xrplAccount: applicant.xrplAddress,
  }, undefined, { id: anchorId, kind: 'verinow_relief' });
}

function anchorWalletReadable(row, applicant) {
  try {
    return decryptPrivateData(row).xrplAccount === applicant.xrplAddress;
  } catch {
    return false;
  }
}

function createMemoryVeriNowStore() {
  const applicants = new Map();
  const reliefNeeds = new Map();
  const anchors = new Map();

  return {
    async createApplicant(record, nowMs = Date.now()) {
      for (const existing of applicants.values()) {
        if (existing.xrplAddress === record.xrplAddress) {
          return { conflict: 'applicant_address_taken' };
        }
      }
      if (applicants.has(record.id)) return { conflict: 'applicant_exists' };
      const at = iso(nowMs);
      const saved = {
        id: record.id,
        applicantType: record.applicantType,
        applicantKind: record.applicantKind,
        organizationName: record.organizationName,
        jurisdiction: record.jurisdiction,
        xrplAddress: record.xrplAddress,
        applicationId: record.applicationId || null,
        status: record.status || 'pending',
        publicRecord: clone(record.publicRecord),
        officialEmail: {
          address: record.officialEmail.address,
          verified: Boolean(record.officialEmail.verified),
          method: record.officialEmail.method || null,
          verifiedAt: iso(record.officialEmail.verifiedAt),
        },
        emailChallengeHash: record.emailChallengeHash || null,
        emailChallengeExpiresAt: iso(record.emailChallengeExpiresAt),
        onboarding: { status: (record.onboarding && record.onboarding.status) || 'incomplete' },
        sanctionsScreening: {
          result: (record.sanctionsScreening && record.sanctionsScreening.result) || 'pending',
          screenedAt: iso(record.sanctionsScreening && record.sanctionsScreening.screenedAt),
        },
        allowedCategories: [...(record.allowedCategories || [])],
        verifiedBy: record.verifiedBy || null,
        verifiedAt: iso(record.verifiedAt),
        rejectionReason: record.rejectionReason || null,
        createdAt: at,
        updatedAt: at,
      };
      applicants.set(saved.id, saved);
      return clone(saved);
    },

    async getApplicant(id) {
      return clone(applicants.get(id) || null);
    },

    async getApplicantByAddress(xrplAddress) {
      for (const a of applicants.values()) {
        if (a.xrplAddress === xrplAddress) return clone(a);
      }
      return null;
    },

    async listApplicants({ status = null } = {}) {
      return [...applicants.values()]
        .filter((a) => !status || a.status === status)
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
        .map(clone);
    },

    async updateApplicant(id, patch, nowMs = Date.now()) {
      const cur = applicants.get(id);
      if (!cur) return null;
      if (patch.xrplAddress && patch.xrplAddress !== cur.xrplAddress) {
        for (const other of applicants.values()) {
          if (other.id !== id && other.xrplAddress === patch.xrplAddress) {
            return { conflict: 'applicant_address_taken' };
          }
        }
      }
      const next = {
        ...cur,
        ...(patch.status !== undefined ? { status: patch.status } : {}),
        ...(patch.applicationId !== undefined ? { applicationId: patch.applicationId } : {}),
        ...(patch.publicRecord !== undefined ? { publicRecord: clone(patch.publicRecord) } : {}),
        ...(patch.officialEmail !== undefined ? {
          officialEmail: {
            address: patch.officialEmail.address,
            verified: Boolean(patch.officialEmail.verified),
            method: patch.officialEmail.method || null,
            verifiedAt: iso(patch.officialEmail.verifiedAt),
          },
        } : {}),
        ...(patch.emailChallengeHash !== undefined ? { emailChallengeHash: patch.emailChallengeHash } : {}),
        ...(patch.emailChallengeExpiresAt !== undefined ? { emailChallengeExpiresAt: iso(patch.emailChallengeExpiresAt) } : {}),
        ...(patch.onboarding !== undefined ? { onboarding: { status: patch.onboarding.status } } : {}),
        ...(patch.sanctionsScreening !== undefined ? {
          sanctionsScreening: {
            result: patch.sanctionsScreening.result,
            screenedAt: iso(patch.sanctionsScreening.screenedAt),
          },
        } : {}),
        ...(patch.allowedCategories !== undefined ? { allowedCategories: [...patch.allowedCategories] } : {}),
        ...(patch.verifiedBy !== undefined ? { verifiedBy: patch.verifiedBy } : {}),
        ...(patch.verifiedAt !== undefined ? { verifiedAt: iso(patch.verifiedAt) } : {}),
        ...(patch.rejectionReason !== undefined ? { rejectionReason: patch.rejectionReason } : {}),
        updatedAt: iso(nowMs),
      };
      applicants.set(id, next);
      return clone(next);
    },

    async ensureAnchorApplication(applicant) {
      const cur = applicants.get(applicant.id);
      if (cur) cur.applicationId = applicant.id;
      const existing = anchors.get(applicant.id);
      if (!existing || !anchorWalletReadable(existing, applicant)) {
        const sealed = sealAnchorPrivateData(applicant, applicant.id);
        const at = new Date().toISOString();
        anchors.set(applicant.id, {
          id: applicant.id,
          kind: 'verinow_relief',
          public_name: applicant.organizationName,
          public_summary: 'VeriNow verified emergency relief applicant (' + applicant.jurisdiction + ')',
          xrpl_account: applicant.xrplAddress,
          public_listing: false,
          status: 'verified',
          private_data: sealed.data,
          private_nonce: sealed.nonce,
          private_auth_tag: sealed.authTag,
          created_at: existing ? existing.created_at : at,
          updated_at: at,
          flagged_at: null,
        });
      }
      return applicant.applicationId || applicant.id;
    },

    /** Memory-mode anchor row, for resolveCharity when there is no applications table. */
    async getAnchorApplication(id) {
      const row = anchors.get(id);
      return row ? clone(row) : null;
    },

    async createReliefNeed(record, nowMs = Date.now()) {
      if (reliefNeeds.has(record.needId)) return { conflict: 'relief_need_exists' };
      const at = iso(nowMs);
      const saved = {
        needId: record.needId,
        applicantId: record.applicantId,
        reliefCategory: record.reliefCategory,
        incidentName: record.incidentName,
        incidentCode: record.incidentCode || null,
        jurisdiction: record.jurisdiction,
        urgency: record.urgency || 'immediate',
        createdAt: at,
        updatedAt: at,
      };
      reliefNeeds.set(saved.needId, saved);
      return clone(saved);
    },

    async getReliefNeed(needId) {
      return clone(reliefNeeds.get(needId) || null);
    },

    async isReliefNeed(needId) {
      return reliefNeeds.has(needId);
    },

    async listReliefNeeds({ applicantId = null, reliefCategory = null, urgency = null } = {}) {
      return [...reliefNeeds.values()]
        .filter((n) => (!applicantId || n.applicantId === applicantId)
          && (!reliefCategory || n.reliefCategory === reliefCategory)
          && (!urgency || n.urgency === urgency))
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
        .map(clone);
    },
  };
}

function createPgVeriNowStore({ pool, getPool: providePool } = {}) {
  let connectionPool = pool || null;
  function getPool() {
    if (providePool) return providePool();
    if (connectionPool) return connectionPool;
    if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is not configured.');
    connectionPool = new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: process.env.DATABASE_SSL === 'false' ? false : { rejectUnauthorized: true },
      max: 5,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 5_000,
    });
    return connectionPool;
  }

  return {
    async createApplicant(record, nowMs = Date.now()) {
      const at = iso(nowMs);
      const pr = record.publicRecord || {};
      const oe = record.officialEmail || {};
      const ob = record.onboarding || {};
      const sc = record.sanctionsScreening || {};
      try {
        const sql = [
          'INSERT INTO verinow_applicants (',
          '  id, applicant_type, applicant_kind, organization_name, jurisdiction,',
          '  xrpl_address, application_id, status,',
          '  public_record_source, public_record_match, public_record_id,',
          '  public_record_official_domain, public_record_source_url,',
          '  ein, subsection_code, revoked,',
          '  official_email, official_email_verified, official_email_method,',
          '  official_email_verified_at, email_challenge_hash, email_challenge_expires_at,',
          '  onboarding_status, sanctions_result, sanctions_screened_at,',
          '  allowed_categories, verified_by, verified_at, rejection_reason,',
          '  created_at, updated_at',
          ') VALUES (',
          '  $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$30',
          ') RETURNING *',
        ].join('\n');
        const { rows } = await getPool().query(sql, [
          record.id,
          record.applicantType,
          record.applicantKind,
          record.organizationName,
          record.jurisdiction,
          record.xrplAddress,
          record.applicationId || null,
          record.status || 'pending',
          pr.source,
          pr.matchResult || 'pending',
          pr.recordId,
          pr.officialDomain,
          pr.sourceUrl || null,
          pr.ein || null,
          pr.subsectionCode || null,
          Boolean(pr.revoked),
          oe.address,
          Boolean(oe.verified),
          oe.method || null,
          iso(oe.verifiedAt),
          record.emailChallengeHash || null,
          iso(record.emailChallengeExpiresAt),
          ob.status || 'incomplete',
          sc.result || 'pending',
          iso(sc.screenedAt),
          record.allowedCategories || [],
          record.verifiedBy || null,
          iso(record.verifiedAt),
          record.rejectionReason || null,
          at,
        ]);
        return applicantFromRow(rows[0]);
      } catch (err) {
        const conflict = pgConflict(err);
        if (conflict) return { conflict };
        throw err;
      }
    },

    async getApplicant(id) {
      const { rows } = await getPool().query('SELECT * FROM verinow_applicants WHERE id = $1', [id]);
      return rows[0] ? applicantFromRow(rows[0]) : null;
    },

    async getApplicantByAddress(xrplAddress) {
      const { rows } = await getPool().query('SELECT * FROM verinow_applicants WHERE xrpl_address = $1', [xrplAddress]);
      return rows[0] ? applicantFromRow(rows[0]) : null;
    },

    async listApplicants({ status = null } = {}) {
      const { rows } = await getPool().query(
        'SELECT * FROM verinow_applicants WHERE ($1::text IS NULL OR status = $1) ORDER BY created_at DESC LIMIT 500',
        [status]
      );
      return rows.map(applicantFromRow);
    },

    async updateApplicant(id, patch, nowMs = Date.now()) {
      const cur = await this.getApplicant(id);
      if (!cur) return null;
      const pr = patch.publicRecord !== undefined ? patch.publicRecord : cur.publicRecord;
      const oe = patch.officialEmail !== undefined ? patch.officialEmail : cur.officialEmail;
      const ob = patch.onboarding !== undefined ? patch.onboarding : cur.onboarding;
      const sc = patch.sanctionsScreening !== undefined ? patch.sanctionsScreening : cur.sanctionsScreening;
      const at = iso(nowMs);
      try {
        const sql = [
          'UPDATE verinow_applicants SET',
          '  status = $2, application_id = $3,',
          '  public_record_source = $4, public_record_match = $5, public_record_id = $6,',
          '  public_record_official_domain = $7, public_record_source_url = $8,',
          '  ein = $9, subsection_code = $10, revoked = $11,',
          '  official_email = $12, official_email_verified = $13, official_email_method = $14,',
          '  official_email_verified_at = $15, email_challenge_hash = $16, email_challenge_expires_at = $17,',
          '  onboarding_status = $18, sanctions_result = $19, sanctions_screened_at = $20,',
          '  allowed_categories = $21, verified_by = $22, verified_at = $23,',
          '  rejection_reason = $24, updated_at = $25',
          'WHERE id = $1 RETURNING *',
        ].join('\n');
        const { rows } = await getPool().query(sql, [
          id,
          patch.status !== undefined ? patch.status : cur.status,
          patch.applicationId !== undefined ? patch.applicationId : cur.applicationId,
          pr.source,
          pr.matchResult || 'pending',
          pr.recordId,
          pr.officialDomain,
          pr.sourceUrl || null,
          pr.ein || null,
          pr.subsectionCode || null,
          Boolean(pr.revoked),
          oe.address,
          Boolean(oe.verified),
          oe.method || null,
          iso(oe.verifiedAt),
          patch.emailChallengeHash !== undefined ? patch.emailChallengeHash : cur.emailChallengeHash,
          iso(patch.emailChallengeExpiresAt !== undefined ? patch.emailChallengeExpiresAt : cur.emailChallengeExpiresAt),
          ob.status || 'incomplete',
          sc.result || 'pending',
          iso(sc.screenedAt),
          patch.allowedCategories !== undefined ? patch.allowedCategories : cur.allowedCategories,
          patch.verifiedBy !== undefined ? patch.verifiedBy : cur.verifiedBy,
          iso(patch.verifiedAt !== undefined ? patch.verifiedAt : cur.verifiedAt),
          patch.rejectionReason !== undefined ? patch.rejectionReason : cur.rejectionReason,
          at,
        ]);
        return rows[0] ? applicantFromRow(rows[0]) : null;
      } catch (err) {
        const conflict = pgConflict(err);
        if (conflict) return { conflict };
        throw err;
      }
    },

    async ensureAnchorApplication(applicant, nowMs = Date.now()) {
      const at = iso(nowMs);
      if (applicant.applicationId) {
        // Anchors written before private_data was sealed hold empty bytes; re-seal those so the
        // shared donor path can read the applicant's linked wallet.
        const { rows } = await getPool().query(
          'SELECT id, kind, private_data, private_nonce, private_auth_tag FROM applications WHERE id = $1',
          [applicant.applicationId]
        );
        if (rows[0] && !anchorWalletReadable(rows[0], applicant)) {
          const resealed = sealAnchorPrivateData(applicant, applicant.applicationId);
          await getPool().query(
            'UPDATE applications SET private_data = $2, private_nonce = $3, private_auth_tag = $4, updated_at = $5 WHERE id = $1',
            [applicant.applicationId, resealed.data, resealed.nonce, resealed.authTag, at]
          );
        }
        return applicant.applicationId;
      }
      const sealed = sealAnchorPrivateData(applicant, applicant.id);
      const sql = [
        'INSERT INTO applications (',
        '  id, kind, public_name, public_summary, xrpl_account, public_listing,',
        '  status, private_data, private_nonce, private_auth_tag, created_at, updated_at',
        ") VALUES ($1, 'verinow_relief', $2, $3, $4, FALSE, 'verified', $5, $6, $7, $8, $8)",
        'ON CONFLICT (id) DO UPDATE SET',
        "  public_name = EXCLUDED.public_name, xrpl_account = EXCLUDED.xrpl_account, status = 'verified',",
        '  private_data = EXCLUDED.private_data, private_nonce = EXCLUDED.private_nonce,',
        '  private_auth_tag = EXCLUDED.private_auth_tag, updated_at = EXCLUDED.updated_at',
      ].join('\n');
      await getPool().query(sql, [
        applicant.id,
        applicant.organizationName,
        'VeriNow verified emergency relief applicant (' + applicant.jurisdiction + ')',
        applicant.xrplAddress,
        sealed.data,
        sealed.nonce,
        sealed.authTag,
        at,
      ]);
      await getPool().query(
        'UPDATE verinow_applicants SET application_id = $2, updated_at = $3 WHERE id = $1',
        [applicant.id, applicant.id, at]
      );
      return applicant.id;
    },

    async createReliefNeed(record, nowMs = Date.now()) {
      const at = iso(nowMs);
      try {
        const sql = [
          'INSERT INTO verinow_relief_needs (',
          '  need_id, applicant_id, relief_category, incident_name,',
          '  incident_code, jurisdiction, urgency, created_at, updated_at',
          ') VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8) RETURNING *',
        ].join('\n');
        const { rows } = await getPool().query(sql, [
          record.needId,
          record.applicantId,
          record.reliefCategory,
          record.incidentName,
          record.incidentCode || null,
          record.jurisdiction,
          record.urgency || 'immediate',
          at,
        ]);
        return reliefNeedFromRow(rows[0]);
      } catch (err) {
        const conflict = pgConflict(err);
        if (conflict) return { conflict };
        throw err;
      }
    },

    async getReliefNeed(needId) {
      const { rows } = await getPool().query('SELECT * FROM verinow_relief_needs WHERE need_id = $1', [needId]);
      return rows[0] ? reliefNeedFromRow(rows[0]) : null;
    },

    async isReliefNeed(needId) {
      const { rows } = await getPool().query('SELECT 1 FROM verinow_relief_needs WHERE need_id = $1', [needId]);
      return rows.length > 0;
    },

    async listReliefNeeds({ applicantId = null, reliefCategory = null, urgency = null } = {}) {
      const sql = [
        'SELECT * FROM verinow_relief_needs',
        'WHERE ($1::uuid IS NULL OR applicant_id = $1)',
        '  AND ($2::text IS NULL OR relief_category = $2)',
        '  AND ($3::text IS NULL OR urgency = $3)',
        'ORDER BY created_at DESC LIMIT 500',
      ].join('\n');
      const { rows } = await getPool().query(sql, [applicantId, reliefCategory, urgency]);
      return rows.map(reliefNeedFromRow);
    },
  };
}

module.exports = {
  createMemoryVeriNowStore,
  createPgVeriNowStore,
};
