'use strict';

/**
 * Persistence for VeriPro Job Connector (migration 031). Two stores, one interface:
 *   createMemoryVeriProStore()                single-process Maps (local dev, tests)
 *   createPgVeriProStore({ pool | getPool })  Postgres (migrations/031_veripro_jobs.sql)
 *
 * Mirrors verinowStore.js cleanly. Records are camelCase. Zero custody: stores only
 * public-records-verified member state and job metadata linked 1:1 to shared
 * charity_needs rows. Real USD dollar amounts are stored directly on each job.
 */

const { randomUUID } = require('node:crypto');
const { Pool } = require('pg');
const { encryptPrivateData, decryptPrivateData } = require('./applicationData');
const {
  confidentialityFingerprintRecord, confidentialityFingerprintRecords,
  matchesConfidentialityFingerprint, normalizeConfidentialityAddress,
} = require('./proConfidentiality');

function comparableAddress(address) {
  try { return normalizeConfidentialityAddress(address); } catch { return address; }
}

const iso = (v) => (v == null ? null : new Date(v).toISOString());
const clone = (v) => (v == null ? v : structuredClone(v));

function memberFromRow(r) {
  return {
    id: r.id,
    memberRole: r.member_role,
    organizationName: r.organization_name,
    tradeCategory: r.trade_category,
    payoutMinUsd: r.payout_min_usd == null ? null : Number(r.payout_min_usd),
    payoutMaxUsd: r.payout_max_usd == null ? null : Number(r.payout_max_usd),
    jurisdiction: r.jurisdiction,
    xrplAddress: r.xrpl_address,
    applicationId: r.application_id || null,
    status: r.status,
    publicRecord: {
      source: r.public_record_source,
      matchResult: r.public_record_match,
      recordId: r.public_record_id,
      ...(r.public_record_source_url ? { sourceUrl: r.public_record_source_url } : {}),
    },
    contactEmail: {
      address: r.contact_email,
      verified: Boolean(r.contact_email_verified),
      verifiedAt: iso(r.contact_email_verified_at),
    },
    emailChallengeHash: r.email_challenge_hash || null,
    emailChallengeExpiresAt: iso(r.email_challenge_expires_at),
    sanctionsScreening: {
      result: r.sanctions_result,
      screenedAt: iso(r.sanctions_screened_at),
    },
    verifiedBy: r.verified_by || null,
    verifiedAt: iso(r.verified_at),
    rejectionReason: r.rejection_reason || null,
    createdAt: iso(r.created_at),
    updatedAt: iso(r.updated_at),
  };
}

function jobFromRow(r) {
  return {
    needId: r.need_id,
    posterMemberId: r.poster_member_id,
    acceptedProId: r.accepted_pro_id || null,
    sourceWing: r.source_wing,
    tradeCategory: r.trade_category,
    jobTitle: r.job_title,
    jurisdiction: r.jurisdiction,
    scopeSummary: r.scope_summary,
    amountUsd: Number(r.amount_usd),
    jobStatus: r.job_status,
    acceptedAt: iso(r.accepted_at),
    completedAt: iso(r.completed_at),
    createdAt: iso(r.created_at),
    updatedAt: iso(r.updated_at),
  };
}

function confidentialityFromRow(r) {
  return {
    memberId: r.member_id,
    account: r.account,
    version: r.version,
    textSha256: r.text_sha256,
    text: r.accepted_text,
    acceptedAt: iso(r.accepted_at),
    platform: r.platform,
    ...(r.account_fingerprint ? { accountFingerprint: r.account_fingerprint } : {}),
    ...(r.account_fingerprint_key_id ? { accountFingerprintKeyId: r.account_fingerprint_key_id } : {}),
  };
}

function pgConflict(err) {
  if (!err || err.code !== '23505') return null;
  const c = err.constraint || '';
  if (c.includes('xrpl_address')) return 'member_address_taken';
  if (c.includes('veripro_jobs_pkey')) return 'job_exists';
  return 'conflict';
}

/**
 * The anchor application row a verified VeriPro member owns. private_data is sealed
 * with the same AES-256-GCM application-data key and JSON shape charity applications
 * use, so the shared donor / custody / delivery path can read the member's linked
 * XRPL wallet.
 */
function sealAnchorPrivateData(member, anchorId) {
  return encryptPrivateData({
    organizationName: member.organizationName,
    xrplAccount: member.xrplAddress,
  }, undefined, { id: anchorId, kind: 'veripro_member' });
}

function anchorWalletReadable(row, member) {
  try {
    return decryptPrivateData(row).xrplAccount === member.xrplAddress;
  } catch {
    return false;
  }
}

function createMemoryVeriProStore() {
  let claimLimitReached = null;
  let deletionCleanup = null;
  let deletionClaims = null;
  let deletionEscrows = null;
  let deletionSnapshot = null;
  const members = new Map();
  const jobs = new Map();
  const anchors = new Map();
  const walletProofUses = new Map();
  const confidentiality = new Map();
  const deletedConfidentiality = [];

  return {
    async recordConfidentialityAcceptance(record) {
      const member = members.get(record.memberId);
      if (!member || member.status !== 'verified') return null;
      const key = JSON.stringify([record.memberId, record.version, record.textSha256]);
      if (!confidentiality.has(key)) confidentiality.set(key, Object.freeze(clone(record)));
      return clone(confidentiality.get(key));
    },
    async getConfidentialityAcceptance(memberId, version = null, textSha256 = null) {
      const rows = [...confidentiality.values()].filter((r) => r.memberId === memberId
        && (version === null || (r.version === version && r.textSha256 === textSha256)));
      rows.sort((a, b) => Date.parse(b.acceptedAt) - Date.parse(a.acceptedAt));
      return clone(rows[0] || null);
    },
    bindDeletionCleanup(cleanup) {
      deletionCleanup = cleanup;
    },
    bindDeletionEscrows(read) {
      deletionEscrows = read;
    },
    memoryMemberSessionAllowed(applicationId) {
      if (!anchors.has(applicationId)) return true;
      for (const m of members.values()) {
        if (!m.deletedAt && m.applicationId === applicationId) return true;
      }
      return false;
    },
    bindDeletionClaims(release) {
      deletionClaims = release;
    },
    deleteMemberForWallet(address) {
      const wanted = comparableAddress(address);
      for (const m of members.values()) {
        if (!m.deletedAt && comparableAddress(m.xrplAddress) === wanted) return this.removeMember(m.id);
      }
      return false;
    },
    async deleteMember(id) {
      return this.removeMember(id);
    },
    removeMember(id) {
      const member = members.get(id);
      if (!member || member.deletedAt) return false;
      const wallet = comparableAddress(member.xrplAddress);
      for (const { escrow, need } of deletionEscrows ? deletionEscrows() : []) {
        const job = jobs.get(escrow.needId);
        if ((job && (job.posterMemberId === id || job.acceptedProId === id))
            || (need && ((member.applicationId && need.applicationId === member.applicationId)
              || need.claimedByMemberId === id
              || (!need.claimedByMemberId && need.vendorAddress === wallet)))
            || escrow.owner === wallet || escrow.destination === wallet) {
          throw require('./veriproDeletion').activeEscrowError();
        }
      }
      // Compute every fingerprint before changing anything, so a missing key leaves the member intact.
      const keys = [...confidentiality.keys()].filter((key) => confidentiality.get(key).memberId === id);
      const scrubbed = keys.map((key) => {
        const r = confidentiality.get(key);
        const { fingerprint, keyId } = confidentialityFingerprintRecord(r.account);
        return Object.freeze({
          memberId: null,
          account: null,
          accountFingerprint: fingerprint,
          accountFingerprintKeyId: keyId,
          version: r.version,
          textSha256: r.textSha256,
          text: null,
          acceptedAt: r.acceptedAt,
          platform: null,
          scrubbedAt: iso(Date.now()),
        });
      });
      const anchor = member.applicationId ? anchors.get(member.applicationId) : null;
      const ownAnchor = anchor && anchor.kind === 'veripro_member' ? anchor : null;
      const restorePortal = deletionSnapshot ? deletionSnapshot() : null;
      const savedJobs = new Map(jobs);
      const savedConfidentiality = new Map(confidentiality);
      const savedDeletedCount = deletedConfidentiality.length;
      const savedAnchor = ownAnchor ? { ...ownAnchor } : null;
      try {
        // Revoke sessions first: if this fails, the member and its other data remain unchanged.
        if (deletionCleanup && (ownAnchor || deletionClaims)) {
          deletionCleanup(ownAnchor ? ownAnchor.id : null, [...new Set([member.xrplAddress, wallet])],
            [...anchors.values()].filter((a) => a.kind === 'veripro_member').map((a) => a.id));
        }
        const releasedClaims = deletionClaims
          ? deletionClaims(id, [...new Set([member.xrplAddress, wallet])], jobs, ownAnchor ? ownAnchor.id : null)
          : [];
        for (const key of keys) confidentiality.delete(key);
        deletedConfidentiality.push(...scrubbed);
        for (const [needId, job] of jobs) {
          if (job.acceptedProId === id) {
            jobs.set(needId, releasedClaims.includes(needId) && job.jobStatus === 'accepted'
              ? { ...job, acceptedProId: null, jobStatus: 'open', acceptedAt: null, updatedAt: iso(Date.now()) }
              : { ...job, acceptedProId: null });
          }
        }
        if (ownAnchor) {
          Object.assign(ownAnchor, {
            status: 'rejected', organizationName: 'Deleted', xrplAccount: null,
            private_data: Buffer.alloc(0), private_nonce: Buffer.alloc(0), private_auth_tag: Buffer.alloc(0),
            updatedAt: iso(Date.now()),
          });
        }
        if ([...jobs.values()].some((job) => job.posterMemberId === id)) {
          // Posted jobs must retain a reference to their poster; the remaining row holds no personal data.
          const ts = iso(Date.now());
          members.set(id, {
            id: member.id,
            memberRole: member.memberRole,
            organizationName: 'Deleted',
            tradeCategory: member.tradeCategory,
            payoutMinUsd: null,
            payoutMaxUsd: null,
            jurisdiction: '',
            xrplAddress: null,
            applicationId: null,
            status: 'rejected',
            publicRecord: { source: member.publicRecord.source, matchResult: 'revoked', recordId: '' },
            contactEmail: { address: '', verified: false, verifiedAt: null },
            emailChallengeHash: null,
            emailChallengeExpiresAt: null,
            sanctionsScreening: { result: 'unscreened', screenedAt: null },
            verifiedBy: null,
            verifiedAt: null,
            rejectionReason: null,
            createdAt: member.createdAt,
            updatedAt: ts,
            deletedAt: ts,
          });
        } else {
          members.delete(id);
        }
        return true;
      } catch (error) {
        const restoreMap = (map, saved) => {
          map.clear();
          for (const [key, value] of saved) map.set(key, value);
        };
        restoreMap(jobs, savedJobs);
        restoreMap(confidentiality, savedConfidentiality);
        deletedConfidentiality.length = savedDeletedCount;
        members.set(id, member);
        if (ownAnchor) {
          for (const key of Object.keys(ownAnchor)) delete ownAnchor[key];
          Object.assign(ownAnchor, savedAnchor);
        }
        if (restorePortal) restorePortal();
        throw error;
      }
    },
    bindDeletionSnapshot(snapshot) { deletionSnapshot = snapshot; },
    async getDeletedMember(id) {
      const m = members.get(id);
      return m && m.deletedAt ? clone(m) : null;
    },
    async findDeletedConfidentialityAcceptances(account) {
      const candidates = confidentialityFingerprintRecords(account);
      return deletedConfidentiality
        .filter((r) => matchesConfidentialityFingerprint(
          { fingerprint: r.accountFingerprint, keyId: r.accountFingerprintKeyId }, candidates))
        .map(clone);
    },
    async createMember(record, nowMs = Date.now()) {
      const { NEED_TRADE_CATEGORIES } = require('./charityPortal');
      if (!NEED_TRADE_CATEGORIES.includes(record.tradeCategory)) {
        const error = Object.assign(new Error('invalid_trade_category'), {
          code: record.tradeCategory == null ? '23502' : '23514',
        });
        throw error;
      }
      if (members.get(record.id)?.deletedAt) {
        throw Object.assign(new Error('conflict'), { code: '23505' });
      }
      for (const existing of members.values()) {
        if (existing.xrplAddress === record.xrplAddress) {
          return { conflict: 'member_address_taken' };
        }
      }
      const ts = iso(nowMs);
      const row = {
        id: record.id,
        memberRole: record.memberRole,
        organizationName: record.organizationName,
        tradeCategory: record.tradeCategory,
        jurisdiction: record.jurisdiction,
        xrplAddress: record.xrplAddress,
        applicationId: record.applicationId || null,
        status: record.status || 'pending',
        publicRecord: clone(record.publicRecord),
        contactEmail: clone(record.contactEmail),
        emailChallengeHash: record.emailChallengeHash || null,
        emailChallengeExpiresAt: iso(record.emailChallengeExpiresAt),
        sanctionsScreening: clone(record.sanctionsScreening || { result: 'unscreened', screenedAt: null }),
        verifiedBy: record.verifiedBy || null,
        verifiedAt: iso(record.verifiedAt),
        rejectionReason: record.rejectionReason || null,
        createdAt: ts,
        updatedAt: ts,
      };
      members.set(row.id, row);
      return clone(row);
    },

    async getMember(id) {
      const m = members.get(id);
      return m && !m.deletedAt ? clone(m) : null;
    },
    async getMembers(ids) {
      return [...new Set(ids)].map((id) => members.get(id)).filter((m) => m && !m.deletedAt).map(clone);
    },

    async getMemberByAddress(xrplAddress) {
      for (const m of members.values()) {
        if (m.xrplAddress === xrplAddress) return clone(m);
      }
      return null;
    },

    async listMembers({ status, tradeCategory, memberRole } = {}) {
      let rows = [...members.values()].filter((m) => !m.deletedAt);
      if (status) rows = rows.filter((m) => m.status === status);
      if (tradeCategory) rows = rows.filter((m) => m.tradeCategory === tradeCategory);
      if (memberRole) rows = rows.filter((m) => m.memberRole === memberRole);
      rows.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
      return rows.map(clone);
    },

    async setPayoutRange(id, { payoutMinUsd, payoutMaxUsd }, nowMs = Date.now()) {
      const m = members.get(id);
      if (!m || m.status !== 'verified') return null;
      const next = { ...clone(m), payoutMinUsd, payoutMaxUsd, updatedAt: iso(nowMs) };
      members.set(id, next);
      return clone(next);
    },

    async updateMember(id, patch, nowMs = Date.now()) {
      const m = members.get(id);
      if (!m || m.deletedAt) return null;
      const next = clone(m);
      if (patch.status !== undefined) next.status = patch.status;
      if (patch.applicationId !== undefined) next.applicationId = patch.applicationId;
      if (patch.publicRecord) next.publicRecord = { ...next.publicRecord, ...patch.publicRecord };
      if (patch.contactEmail) next.contactEmail = { ...next.contactEmail, ...patch.contactEmail };
      if (patch.emailChallengeHash !== undefined) next.emailChallengeHash = patch.emailChallengeHash;
      if (patch.emailChallengeExpiresAt !== undefined) next.emailChallengeExpiresAt = iso(patch.emailChallengeExpiresAt);
      if (patch.sanctionsScreening) next.sanctionsScreening = { ...next.sanctionsScreening, ...patch.sanctionsScreening };
      if (patch.verifiedBy !== undefined) next.verifiedBy = patch.verifiedBy;
      if (patch.verifiedAt !== undefined) next.verifiedAt = iso(patch.verifiedAt);
      if (patch.rejectionReason !== undefined) next.rejectionReason = patch.rejectionReason;
      next.updatedAt = iso(nowMs);
      members.set(id, next);
      return clone(next);
    },

    async ensureAnchorApplication(member, nowMs = Date.now()) {
      const live = members.get(member.id);
      if (!live || live.deletedAt) throw new Error('VeriPro member not found.');
      const anchorId = live.applicationId || member.applicationId || randomUUID();
      const sealed = sealAnchorPrivateData(member, anchorId);
      const anchor = {
        id: anchorId,
        kind: 'veripro_member',
        status: 'verified',
        organizationName: member.organizationName,
        xrplAccount: member.xrplAddress,
        private_data: sealed.data,
        private_nonce: sealed.nonce,
        private_auth_tag: sealed.authTag,
        updatedAt: iso(nowMs),
      };
      anchors.set(anchorId, anchor);
      const current = members.get(member.id);
      if (current && current.applicationId !== anchorId) {
        current.applicationId = anchorId;
        current.updatedAt = iso(nowMs);
      }
      return anchorId;
    },

    async getAnchorApplication(id) {
      return clone(anchors.get(id) || null);
    },

    memoryMemberExists(id) {
      const m = members.get(id);
      return Boolean(m && !m.deletedAt);
    },
    async createJob(record, nowMs = Date.now()) {
      if (!this.memoryMemberExists(record.posterMemberId)
          || (record.acceptedProId && !this.memoryMemberExists(record.acceptedProId))) {
        return { conflict: 'member_not_found' };
      }
      if (jobs.has(record.needId)) return { conflict: 'job_exists' };
      const ts = iso(nowMs);
      const row = {
        needId: record.needId,
        posterMemberId: record.posterMemberId,
        acceptedProId: record.acceptedProId || null,
        sourceWing: record.sourceWing || 'veripro',
        tradeCategory: record.tradeCategory,
        jobTitle: record.jobTitle,
        jurisdiction: record.jurisdiction,
        scopeSummary: record.scopeSummary,
        amountUsd: Number(record.amountUsd),
        jobStatus: record.jobStatus || 'open',
        acceptedAt: iso(record.acceptedAt),
        completedAt: iso(record.completedAt),
        createdAt: ts,
        updatedAt: ts,
      };
      jobs.set(row.needId, row);
      return clone(row);
    },

    async getJob(needId) {
      return clone(jobs.get(needId) || null);
    },
    bindClaimLimit(check) {
      claimLimitReached = check;
    },
    activeNativeClaims(memberId) {
      return [...jobs.values()].filter((j) => j.acceptedProId === memberId && j.jobStatus === 'accepted').map((j) => j.needId);
    },
    nativeBindingMatches(need, memberId, address) {
      const job = jobs.get(need.id);
      if (!job || job.jobStatus !== 'accepted' || job.acceptedProId !== memberId || job.posterMemberId === memberId) return false;
      const pro = members.get(memberId);
      const poster = members.get(job.posterMemberId);
      return Boolean(pro && poster && pro.xrplAddress === address && poster.xrplAddress === need.vendorAddress);
    },

    async listJobs({ posterMemberId, acceptedProId, tradeCategory, jobStatus, sourceWing, jurisdiction, query } = {}) {
      let rows = [...jobs.values()];
      if (posterMemberId) rows = rows.filter((j) => j.posterMemberId === posterMemberId);
      if (acceptedProId) rows = rows.filter((j) => j.acceptedProId === acceptedProId);
      if (tradeCategory) rows = rows.filter((j) => j.tradeCategory === tradeCategory);
      if (jobStatus) rows = rows.filter((j) => j.jobStatus === jobStatus);
      if (sourceWing) rows = rows.filter((j) => j.sourceWing === sourceWing);
      if (jurisdiction) {
        const needle = jurisdiction.toLowerCase();
        rows = rows.filter((j) => j.jurisdiction.toLowerCase().includes(needle));
      }
      if (query) {
        const q = query.toLowerCase();
        rows = rows.filter((j) =>
          j.jobTitle.toLowerCase().includes(q)
          || j.scopeSummary.toLowerCase().includes(q)
          || j.jurisdiction.toLowerCase().includes(q)
          || j.tradeCategory.toLowerCase().includes(q)
        );
      }
      rows.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
      return rows.map(clone);
    },

    async acceptJob(needId, proMemberId, nowMs = Date.now()) {
      if (!this.memoryMemberExists(proMemberId)) return { conflict: 'member_not_found' };
      const job = jobs.get(needId);
      if (!job) return null;
      if (job.jobStatus !== 'open' || job.acceptedProId) {
        return { conflict: 'job_already_accepted', jobStatus: job.jobStatus, acceptedProId: job.acceptedProId };
      }
      if (claimLimitReached && claimLimitReached(proMemberId)) return { conflict: 'claim_limit_reached' };
      const ts = iso(nowMs);
      const next = {
        ...job,
        acceptedProId: proMemberId,
        jobStatus: 'accepted',
        acceptedAt: ts,
        updatedAt: ts,
      };
      jobs.set(needId, next);
      return clone(next);
    },

    async releaseAcceptance(needId, proMemberId, nowMs = Date.now()) {
      const job = jobs.get(needId);
      if (!job) return null;
      if (job.jobStatus !== 'accepted' || job.acceptedProId !== proMemberId) return clone(job);
      const ts = iso(nowMs);
      const next = {
        ...job,
        acceptedProId: null,
        jobStatus: 'open',
        acceptedAt: null,
        updatedAt: ts,
      };
      jobs.set(needId, next);
      return clone(next);
    },

    async updateJobStatus(needId, jobStatus, nowMs = Date.now()) {
      const job = jobs.get(needId);
      if (!job) return null;
      const ts = iso(nowMs);
      const next = {
        ...job,
        jobStatus,
        ...(jobStatus === 'completed' ? { completedAt: ts } : {}),
        updatedAt: ts,
      };
      jobs.set(needId, next);
      return clone(next);
    },
    async consumeWalletProofJti(jti, expiresAt, nowMs = Date.now()) {
      for (const [k, exp] of walletProofUses) if (Date.parse(exp) <= nowMs) walletProofUses.delete(k);
      if (walletProofUses.has(jti)) return false;
      walletProofUses.set(jti, expiresAt);
      return true;
    },
    async releaseWalletProofJti(jti) {
      walletProofUses.delete(jti);
    },
  };
}

function createPgVeriProStore({ pool, getPool, connectionString } = {}) {
  let owned = null;
  function db() {
    if (pool) return pool;
    if (typeof getPool === 'function') return getPool();
    if (!owned) owned = new Pool({ connectionString: connectionString || process.env.DATABASE_URL });
    return owned;
  }

  return {
    async createMember(record, nowMs = Date.now()) {
      const ts = new Date(nowMs);
      try {
        const res = await db().query(
          `INSERT INTO veripro_members (
             id, member_role, organization_name, trade_category, jurisdiction, xrpl_address,
             application_id, status, public_record_source, public_record_match, public_record_id,
             public_record_source_url, contact_email, contact_email_verified, contact_email_verified_at,
             email_challenge_hash, email_challenge_expires_at, sanctions_result, sanctions_screened_at,
             verified_by, verified_at, rejection_reason, created_at, updated_at
           ) VALUES (
             $1, $2, $3, $4, $5, $6,
             $7, $8, $9, $10, $11,
             $12, $13, $14, $15,
             $16, $17, $18, $19,
             $20, $21, $22, $23, $23
           ) RETURNING *`,
          [
            record.id,
            record.memberRole,
            record.organizationName,
            record.tradeCategory,
            record.jurisdiction,
            record.xrplAddress,
            record.applicationId || null,
            record.status || 'pending',
            record.publicRecord.source,
            record.publicRecord.matchResult || 'unverified',
            record.publicRecord.recordId,
            record.publicRecord.sourceUrl || null,
            record.contactEmail.address,
            Boolean(record.contactEmail.verified),
            record.contactEmail.verifiedAt ? new Date(record.contactEmail.verifiedAt) : null,
            record.emailChallengeHash || null,
            record.emailChallengeExpiresAt ? new Date(record.emailChallengeExpiresAt) : null,
            (record.sanctionsScreening && record.sanctionsScreening.result) || 'unscreened',
            record.sanctionsScreening && record.sanctionsScreening.screenedAt
              ? new Date(record.sanctionsScreening.screenedAt) : null,
            record.verifiedBy || null,
            record.verifiedAt ? new Date(record.verifiedAt) : null,
            record.rejectionReason || null,
            ts,
          ],
        );
        return memberFromRow(res.rows[0]);
      } catch (err) {
        const conflict = pgConflict(err);
        if (conflict) return { conflict };
        throw err;
      }
    },

    async recordConfidentialityAcceptance(record) {
      const saved = await db().query(
        'INSERT INTO pro_confidentiality_acceptances (member_id, account, version, text_sha256, accepted_text, accepted_at, platform) ' +
        "SELECT id, $2, $3, $4, $5, $6, $7 FROM veripro_members WHERE id = $1 AND status = 'verified' " +
        'ON CONFLICT (member_id, version, text_sha256) DO NOTHING RETURNING *',
        [record.memberId, record.account, record.version, record.textSha256, record.text, record.acceptedAt, record.platform]
      );
      if (saved.rows[0]) return confidentialityFromRow(saved.rows[0]);
      const existing = await db().query(
        'SELECT a.* FROM pro_confidentiality_acceptances a JOIN veripro_members m ON m.id = a.member_id ' +
        "WHERE a.member_id = $1 AND a.version = $2 AND a.text_sha256 = $3 AND m.status = 'verified'",
        [record.memberId, record.version, record.textSha256]
      );
      return existing.rows[0] ? confidentialityFromRow(existing.rows[0]) : null;
    },
    async deleteMember(id) {
      const client = await db().connect();
      try {
        await client.query('BEGIN');
        const deleted = await require('./veriproDeletion').deletePgMember(client, id);
        await client.query('COMMIT');
        return deleted;
      } catch (error) {
        await client.query('ROLLBACK').catch(() => {});
        throw error;
      } finally {
        client.release();
      }
    },
    async previewMemberDeletion(id) {
      return require('./veriproDeletion').memberDeletionPreview(db(), id);
    },
    async findDeletedConfidentialityAcceptances(account) {
      const candidates = confidentialityFingerprintRecords(account);
      const res = await db().query(
        'SELECT a.* FROM pro_confidentiality_acceptances a '
        + 'JOIN unnest($1::text[], $2::text[]) AS k(fingerprint, key_id) '
        + 'ON a.account_fingerprint = k.fingerprint '
        + 'AND (a.account_fingerprint_key_id = k.key_id OR a.account_fingerprint_key_id IS NULL) '
        + 'ORDER BY a.accepted_at',
        [candidates.map((c) => c.fingerprint), candidates.map((c) => c.keyId)]);
      return res.rows.map(confidentialityFromRow);
    },
    async getConfidentialityAcceptance(memberId, version = null, textSha256 = null) {
      const res = version === null
        ? await db().query('SELECT * FROM pro_confidentiality_acceptances WHERE member_id = $1 ORDER BY accepted_at DESC LIMIT 1', [memberId])
        : await db().query('SELECT * FROM pro_confidentiality_acceptances WHERE member_id = $1 AND version = $2 AND text_sha256 = $3', [memberId, version, textSha256]);
      return res.rows[0] ? confidentialityFromRow(res.rows[0]) : null;
    },
    async getMember(id) {
      const res = await db().query('SELECT * FROM veripro_members WHERE id = $1', [id]);
      return res.rows[0] && !res.rows[0].deleted_at ? memberFromRow(res.rows[0]) : null;
    },
    async getMembers(ids) {
      if (!ids.length) return [];
      const res = await db().query('SELECT * FROM veripro_members WHERE id = ANY($1::text[])', [[...new Set(ids)]]);
      return res.rows.filter((r) => !r.deleted_at).map(memberFromRow);
    },

    async getMemberByAddress(xrplAddress) {
      const res = await db().query('SELECT * FROM veripro_members WHERE xrpl_address = $1', [xrplAddress]);
      return res.rows[0] && !res.rows[0].deleted_at ? memberFromRow(res.rows[0]) : null;
    },

    async listMembers({ status, tradeCategory, memberRole } = {}) {
      const clauses = [];
      const params = [];
      if (status) {
        params.push(status);
        clauses.push('status = $' + params.length);
      }
      if (tradeCategory) {
        params.push(tradeCategory);
        clauses.push('trade_category = $' + params.length);
      }
      if (memberRole) {
        params.push(memberRole);
        clauses.push('member_role = $' + params.length);
      }
      const where = clauses.length ? ' WHERE ' + clauses.join(' AND ') : '';
      const res = await db().query('SELECT * FROM veripro_members' + where + ' ORDER BY created_at DESC', params);
      return res.rows.filter((r) => !r.deleted_at).map(memberFromRow);
    },

    async setPayoutRange(id, { payoutMinUsd, payoutMaxUsd }, nowMs = Date.now()) {
      const res = await db().query(
        `UPDATE veripro_members SET payout_min_usd = $2, payout_max_usd = $3, updated_at = $4
         WHERE id = $1 AND status = 'verified' RETURNING *`,
        [id, payoutMinUsd, payoutMaxUsd, new Date(nowMs)]
      );
      return res.rows[0] ? memberFromRow(res.rows[0]) : null;
    },

    async updateMember(id, patch, nowMs = Date.now()) {
      const current = await this.getMember(id);
      if (!current) return null;
      const next = {
        ...current,
        ...(patch.status !== undefined ? { status: patch.status } : {}),
        ...(patch.applicationId !== undefined ? { applicationId: patch.applicationId } : {}),
        publicRecord: { ...current.publicRecord, ...(patch.publicRecord || {}) },
        contactEmail: { ...current.contactEmail, ...(patch.contactEmail || {}) },
        emailChallengeHash: patch.emailChallengeHash !== undefined ? patch.emailChallengeHash : current.emailChallengeHash,
        emailChallengeExpiresAt: patch.emailChallengeExpiresAt !== undefined ? iso(patch.emailChallengeExpiresAt) : current.emailChallengeExpiresAt,
        sanctionsScreening: { ...current.sanctionsScreening, ...(patch.sanctionsScreening || {}) },
        verifiedBy: patch.verifiedBy !== undefined ? patch.verifiedBy : current.verifiedBy,
        verifiedAt: patch.verifiedAt !== undefined ? iso(patch.verifiedAt) : current.verifiedAt,
        rejectionReason: patch.rejectionReason !== undefined ? patch.rejectionReason : current.rejectionReason,
      };
      const res = await db().query(
        `UPDATE veripro_members SET
           status = $2,
           application_id = $3,
           public_record_source = $4,
           public_record_match = $5,
           public_record_id = $6,
           public_record_source_url = $7,
           contact_email_verified = $8,
           contact_email_verified_at = $9,
           email_challenge_hash = $10,
           email_challenge_expires_at = $11,
           sanctions_result = $12,
           sanctions_screened_at = $13,
           verified_by = $14,
           verified_at = $15,
           rejection_reason = $16,
           updated_at = $17
         WHERE id = $1
         RETURNING *`,
        [
          id,
          next.status,
          next.applicationId || null,
          next.publicRecord.source,
          next.publicRecord.matchResult,
          next.publicRecord.recordId,
          next.publicRecord.sourceUrl || null,
          Boolean(next.contactEmail.verified),
          next.contactEmail.verifiedAt ? new Date(next.contactEmail.verifiedAt) : null,
          next.emailChallengeHash || null,
          next.emailChallengeExpiresAt ? new Date(next.emailChallengeExpiresAt) : null,
          next.sanctionsScreening.result,
          next.sanctionsScreening.screenedAt ? new Date(next.sanctionsScreening.screenedAt) : null,
          next.verifiedBy || null,
          next.verifiedAt ? new Date(next.verifiedAt) : null,
          next.rejectionReason || null,
          new Date(nowMs),
        ],
      );
      return res.rows[0] ? memberFromRow(res.rows[0]) : null;
    },

    async ensureAnchorApplication(member, nowMs = Date.now()) {
      const ts = new Date(nowMs);
      if (member.applicationId) {
        // Anchors written before private_data was sealed hold empty bytes; re-seal those so the
        // shared donor path can read the member's linked wallet.
        const existing = await db().query(
          'SELECT id, kind, status, private_data, private_nonce, private_auth_tag FROM applications WHERE id = $1',
          [member.applicationId],
        );
        if (existing.rows[0] && existing.rows[0].kind === 'veripro_member' && !anchorWalletReadable(existing.rows[0], member)) {
          const resealed = sealAnchorPrivateData(member, member.applicationId);
          await db().query(
            `UPDATE applications
                SET private_data = $2, private_nonce = $3, private_auth_tag = $4, updated_at = $5
              WHERE id = $1
                AND EXISTS (SELECT 1 FROM veripro_members m
                             WHERE m.id = $6 AND m.application_id = applications.id AND m.deleted_at IS NULL)`,
            [member.applicationId, resealed.data, resealed.nonce, resealed.authTag, ts, member.id],
          );
        }
        return member.applicationId;
      }
      // applications.id is UUID. Mirror verinowStore: insert a real UUID and the actual
      // applications columns, including NOT NULL public_name. public_listing stays FALSE
      // so VeriPro members never appear in the general charity public directory.
      const anchorId = randomUUID();
      const sealed = sealAnchorPrivateData(member, anchorId);
      await db().query(
        `INSERT INTO applications (
           id, kind, public_name, public_summary, xrpl_account, public_listing,
           status, private_data, private_nonce, private_auth_tag, created_at, updated_at
         ) VALUES ($1, 'veripro_member', $2, $3, $4, FALSE, 'verified', $5, $6, $7, $8, $8)`,
        [
          anchorId,
          member.organizationName,
          'VeriPro verified member (' + member.jurisdiction + ')',
          member.xrplAddress,
          sealed.data,
          sealed.nonce,
          sealed.authTag,
          ts,
        ],
      );
      const linked = await db().query(
        `UPDATE veripro_members
            SET application_id = $2, updated_at = $3
          WHERE id = $1 AND application_id IS NULL AND deleted_at IS NULL
          RETURNING application_id`,
        [member.id, anchorId, ts],
      );
      if (linked.rows[0]) return linked.rows[0].application_id;
      // Another request linked an anchor first. Keep that one and drop the unused row.
      const current = await db().query('SELECT application_id FROM veripro_members WHERE id = $1', [member.id]);
      const kept = current.rows[0] && current.rows[0].application_id;
      if (kept && kept !== anchorId) {
        await db().query("DELETE FROM applications WHERE id = $1 AND kind = 'veripro_member'", [anchorId]);
        return kept;
      }
      await db().query("DELETE FROM applications WHERE id = $1 AND kind = 'veripro_member'", [anchorId]);
      throw new Error('VeriPro member not found.');
    },

    async createJob(record, nowMs = Date.now()) {
      const ts = new Date(nowMs);
      const client = await db().connect();
      try {
        await client.query('BEGIN');
        await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['veripro_claim:' + record.posterMemberId]);
        const required = [record.posterMemberId, ...(record.acceptedProId ? [record.acceptedProId] : [])];
        for (const id of required) {
          const member = await client.query('SELECT 1 FROM veripro_members WHERE id = $1 AND deleted_at IS NULL', [id]);
          if (!member.rows[0]) {
            await client.query('ROLLBACK');
            return { conflict: 'member_not_found' };
          }
        }
        const res = await client.query(
          `INSERT INTO veripro_jobs (
             need_id, poster_member_id, accepted_pro_id, source_wing, trade_category,
             job_title, jurisdiction, scope_summary, amount_usd, job_status,
             accepted_at, completed_at, created_at, updated_at
           ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13)
           RETURNING *`,
          [
            record.needId,
            record.posterMemberId,
            record.acceptedProId || null,
            record.sourceWing || 'veripro',
            record.tradeCategory,
            record.jobTitle,
            record.jurisdiction,
            record.scopeSummary,
            Number(record.amountUsd),
            record.jobStatus || 'open',
            record.acceptedAt ? new Date(record.acceptedAt) : null,
            record.completedAt ? new Date(record.completedAt) : null,
            ts,
          ],
        );
        await client.query('COMMIT');
        return jobFromRow(res.rows[0]);
      } catch (err) {
        await client.query('ROLLBACK');
        const conflict = pgConflict(err);
        if (conflict) return { conflict };
        throw err;
      } finally {
        client.release();
      }
    },

    async getJob(needId) {
      const res = await db().query('SELECT * FROM veripro_jobs WHERE need_id = $1', [needId]);
      return res.rows[0] ? jobFromRow(res.rows[0]) : null;
    },

    async listJobs({ posterMemberId, acceptedProId, tradeCategory, jobStatus, sourceWing, jurisdiction, query } = {}) {
      const clauses = [];
      const params = [];
      if (posterMemberId) {
        params.push(posterMemberId);
        clauses.push('poster_member_id = $' + params.length);
      }
      if (acceptedProId) {
        params.push(acceptedProId);
        clauses.push('accepted_pro_id = $' + params.length);
      }
      if (tradeCategory) {
        params.push(tradeCategory);
        clauses.push('trade_category = $' + params.length);
      }
      if (jobStatus) {
        params.push(jobStatus);
        clauses.push('job_status = $' + params.length);
      }
      if (sourceWing) {
        params.push(sourceWing);
        clauses.push('source_wing = $' + params.length);
      }
      if (jurisdiction) {
        params.push('%' + jurisdiction + '%');
        clauses.push('jurisdiction ILIKE $' + params.length);
      }
      if (query) {
        params.push('%' + query + '%');
        const p = '$' + params.length;
        clauses.push('(job_title ILIKE ' + p + ' OR scope_summary ILIKE ' + p + ' OR jurisdiction ILIKE ' + p + ' OR trade_category ILIKE ' + p + ')');
      }
      const where = clauses.length ? ' WHERE ' + clauses.join(' AND ') : '';
      const res = await db().query('SELECT * FROM veripro_jobs' + where + ' ORDER BY created_at DESC', params);
      return res.rows.map(jobFromRow);
    },

    async acceptJob(needId, proMemberId, nowMs = Date.now()) {
      const ts = new Date(nowMs);
      const client = await db().connect();
      try {
        await client.query('BEGIN');
        await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['veripro_claim:' + proMemberId]);
        const member = await client.query('SELECT 1 FROM veripro_members WHERE id = $1 AND deleted_at IS NULL', [proMemberId]);
        if (!member.rows[0]) {
          await client.query('ROLLBACK');
          return { conflict: 'member_not_found' };
        }
        const existing = await client.query('SELECT * FROM veripro_jobs WHERE need_id = $1 FOR UPDATE', [needId]);
        let result;
        if (!existing.rows[0]) result = null;
        else if (existing.rows[0].job_status !== 'open' || existing.rows[0].accepted_pro_id) {
          result = { conflict: 'job_already_accepted', jobStatus: existing.rows[0].job_status, acceptedProId: existing.rows[0].accepted_pro_id };
        } else {
          const active = await client.query(
            `SELECT count(*)::int AS count
                FROM charity_needs n
                LEFT JOIN veripro_jobs j ON j.need_id = n.id
               WHERE n.status = 'open'
                 AND (n.claimed_by_member_id = $1 OR (j.accepted_pro_id = $1 AND j.job_status = 'accepted'))
                 AND NOT EXISTS (SELECT 1 FROM charity_need_escrows e WHERE e.need_id = n.id)`,
            [proMemberId]);
          if (active.rows[0].count >= 25) result = { conflict: 'claim_limit_reached' };
          else {
            const res = await client.query(
              `UPDATE veripro_jobs
                  SET accepted_pro_id = $2, job_status = 'accepted', accepted_at = $3, updated_at = $3
                WHERE need_id = $1 AND job_status = 'open' AND accepted_pro_id IS NULL
                RETURNING *`, [needId, proMemberId, ts]);
            result = res.rows[0] ? jobFromRow(res.rows[0]) : null;
          }
        }
        await client.query('COMMIT');
        return result;
      } catch (error) {
        await client.query('ROLLBACK');
        throw error;
      } finally {
        client.release();
      }
    },

    async releaseAcceptance(needId, proMemberId, nowMs = Date.now()) {
      const ts = new Date(nowMs);
      const res = await db().query(
        `UPDATE veripro_jobs
            SET accepted_pro_id = NULL,
                job_status = 'open',
                accepted_at = NULL,
                updated_at = $3
          WHERE need_id = $1
            AND accepted_pro_id = $2
            AND job_status = 'accepted'
          RETURNING *`,
        [needId, proMemberId, ts],
      );
      if (res.rows[0]) return jobFromRow(res.rows[0]);
      return this.getJob(needId);
    },

    async updateJobStatus(needId, jobStatus, nowMs = Date.now()) {
      const ts = new Date(nowMs);
      const res = await db().query(
        `UPDATE veripro_jobs
            SET job_status = $2,
                completed_at = CASE WHEN $2 = 'completed' THEN $3 ELSE completed_at END,
                updated_at = $3
          WHERE need_id = $1
          RETURNING *`,
        [needId, jobStatus, ts],
      );
      return res.rows[0] ? jobFromRow(res.rows[0]) : null;
    },

    async consumeWalletProofJti(jti, expiresAt, nowMs = Date.now()) {
      await db().query('DELETE FROM veripro_wallet_proof_uses WHERE expires_at <= $1', [new Date(nowMs)]);
      const res = await db().query(
        'INSERT INTO veripro_wallet_proof_uses (jti, expires_at) VALUES ($1, $2) ON CONFLICT (jti) DO NOTHING RETURNING jti',
        [jti, new Date(expiresAt)],
      );
      return res.rows.length === 1;
    },
    async releaseWalletProofJti(jti) {
      await db().query('DELETE FROM veripro_wallet_proof_uses WHERE jti = $1', [jti]);
    },

    async close() {
      if (owned) await owned.end();
    },
  };
}

module.exports = {
  createMemoryVeriProStore,
  createPgVeriProStore,
};
