'use strict';

const { Pool } = require('pg');
const { normalizeEin } = require('./irsRegistry');

function createApplicationStore({ pool } = {}) {
  let connectionPool = pool;

  function getPool() {
    if (connectionPool) return connectionPool;
    if (!process.env.DATABASE_URL) {
      throw new Error('DATABASE_URL is not configured.');
    }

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
    /** Lightweight connectivity probe for monitoring.js: SELECT 1, no table reads. */
    async ping() {
      const { rows } = await getPool().query('SELECT 1 AS ok');
      return rows[0]?.ok === 1;
    },

    async getIrsEoBmfRecordByEin(ein) {
      const normalizedEin = normalizeEin(ein);
      const { rows } = await getPool().query(
        `SELECT record.organization_name, record.state, record.subsection_code,
                record.deductibility_code, record.source_region, sync.fetched_at
         FROM irs_eo_bmf_records AS record
         JOIN irs_eo_bmf_sync_runs AS sync ON sync.id = record.sync_id
         WHERE record.ein = $1`,
        [normalizedEin]
      );
      if (rows[0]) {
        const record = rows[0];
        return {
          source: 'IRS EO BMF',
          status: record.subsection_code === '03' ? 'candidate_501c3' : 'different_subsection',
          checkedAt: record.fetched_at,
          record: {
            name: record.organization_name,
            state: record.state,
            subsectionCode: record.subsection_code,
            deductibilityCode: record.deductibility_code,
            sourceRegion: record.source_region,
          },
        };
      }

      const latestSync = await getPool().query(
        `SELECT fetched_at FROM irs_eo_bmf_sync_runs
         ORDER BY fetched_at DESC LIMIT 1`
      );
      return {
        source: 'IRS EO BMF',
        status: latestSync.rows[0] ? 'not_found_in_dataset' : 'dataset_not_loaded',
        checkedAt: latestSync.rows[0]?.fetched_at || null,
        record: null,
      };
    },

    async create(application, encryptedPrivateData) {
      const { rows } = await getPool().query(
        `INSERT INTO applications (
           id, kind, public_name, public_summary, xrpl_account, public_listing,
           private_data, private_nonce, private_auth_tag, wallet_link_hash, contact_email_hash
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id, kind, public_name, status, created_at`,
        [
          application.id,
          application.kind,
          application.publicName,
          application.publicSummary,
          application.xrplAccount,
          application.publicListing,
          encryptedPrivateData.data,
          encryptedPrivateData.nonce,
          encryptedPrivateData.authTag,
          application.walletLinkHash || null,
          application.contactEmailHash || null,
        ]
      );
      return rows[0];
    },

    /** Charity applications whose HMAC wallet link matches (charityPortal.js). */
    async findCharitiesByWalletLink(linkHash) {
      const { rows } = await getPool().query(
        `SELECT id, kind, public_name, public_summary, xrpl_account, public_listing,
                status, private_data, private_nonce, private_auth_tag, created_at, updated_at, flagged_at
         FROM applications
         WHERE kind = 'charity' AND wallet_link_hash = $1
         ORDER BY created_at DESC
         LIMIT 20`,
        [linkHash]
      );
      return rows;
    },

    /**
     * Applications of one kind (charity or vendor), in offset pages ordered by id, for matching a
     * verified sign-in email to the wallet on its verified application. Callers page until a short page.
     */
    async listApplicationsPage({ kind, limit = 500, offset = 0 } = {}) {
      if (kind !== 'charity' && kind !== 'vendor') throw new Error('listApplicationsPage supports charity and vendor applications only.');
      const size = Math.min(Math.max(Number(limit) || 500, 1), 500);
      const start = Math.max(Number(offset) || 0, 0);
      const { rows } = await getPool().query(
        `SELECT * FROM applications
         WHERE kind = $1
         ORDER BY id ASC
         LIMIT $2 OFFSET $3`,
        [kind, size, start]
      );
      return rows;
    },

    /** Every charity application, in keyset pages, for the account-session bridge. */
    async listCharityApplicationsPage(after = null, limit = 500) {
      const size = Math.min(Math.max(Number(limit) || 500, 1), 500);
      const { rows } = await getPool().query(
        `SELECT * FROM applications
         WHERE kind = 'charity' AND ($1::uuid IS NULL OR id > $1::uuid)
         ORDER BY id ASC
         LIMIT $2`,
        [after, size]
      );
      return rows;
    },

    /** Charity applications created before wallet links existed (backfilled on sign-in). */
    async listCharitiesWithoutWalletLink(limit = 500) {
      const { rows } = await getPool().query(
        `SELECT id, kind, public_name, public_summary, xrpl_account, public_listing,
                status, private_data, private_nonce, private_auth_tag, created_at, updated_at, flagged_at
         FROM applications
         WHERE kind = 'charity' AND wallet_link_hash IS NULL
         ORDER BY created_at
         LIMIT $1`,
        [limit]
      );
      return rows;
    },

    /** Charity applications whose HMAC contact-email hash matches (emailLogin.js). */
    async findCharitiesByEmailHash(emailHash) {
      const { rows } = await getPool().query(
        `SELECT id, kind, public_name, public_summary, xrpl_account, public_listing,
                status, private_data, private_nonce, private_auth_tag, created_at, updated_at, flagged_at
         FROM applications
         WHERE kind = 'charity' AND contact_email_hash = $1
         ORDER BY created_at DESC
         LIMIT 20`,
        [emailHash]
      );
      return rows;
    },

    /** Charity applications created before email hashes existed (backfilled on email sign-in). */
    async listCharitiesWithoutEmailHash(limit = 500) {
      const { rows } = await getPool().query(
        `SELECT id, kind, public_name, public_summary, xrpl_account, public_listing,
                status, private_data, private_nonce, private_auth_tag, created_at, updated_at, flagged_at
         FROM applications
         WHERE kind = 'charity' AND contact_email_hash IS NULL
         ORDER BY created_at
         LIMIT $1`,
        [limit]
      );
      return rows;
    },

    async setContactEmailHash(id, emailHash) {
      const { rowCount } = await getPool().query(
        `UPDATE applications SET contact_email_hash = $2
         WHERE id = $1 AND kind = 'charity' AND contact_email_hash IS NULL`,
        [id, emailHash]
      );
      return rowCount === 1;
    },

    async setWalletLinkHash(id, linkHash) {
      const { rowCount } = await getPool().query(
        `UPDATE applications SET wallet_link_hash = $2
         WHERE id = $1 AND kind = 'charity' AND wallet_link_hash IS NULL`,
        [id, linkHash]
      );
      return rowCount === 1;
    },

    async listPublicCharities() {
      const { rows } = await getPool().query(
        `SELECT id, public_name AS name, public_summary AS summary, xrpl_account AS account, public_bio AS bio
         FROM applications
         WHERE kind = 'charity' AND status = 'verified' AND public_listing = TRUE
           AND flagged_at IS NULL
         ORDER BY id`
      );
      return rows;
    },

    /** One publicly listed, verified charity and its bio (charityBio.js), or null. */
    async getPublicCharity(id) {
      const { rows } = await getPool().query(
        `SELECT id, public_name AS name, public_summary AS summary, public_bio AS bio
         FROM applications
         WHERE id = $1 AND kind = 'charity' AND status = 'verified' AND public_listing = TRUE
           AND flagged_at IS NULL`,
        [id]
      );
      return rows[0] || null;
    },

    /** Charity bios for an account, including charities that are not publicly listed. */
    async listCharityBiosForAccount(account) {
      // Without a database this store cannot hold any applications.
      if (!connectionPool && !process.env.DATABASE_URL) return [];
      const { rows } = await getPool().query(
        "SELECT public_bio AS bio FROM applications WHERE kind = 'charity' AND (xrpl_account = $1 OR wallet_proof_account = $1)",
        [account]
      );
      return rows.map((row) => row.bio);
    },

    /** Save a charity's public bio (already normalized by charityBio.normalizeBio). */
    async setPublicBio(id, bio) {
      const { rowCount } = await getPool().query(
        `UPDATE applications SET public_bio = $2::jsonb, updated_at = NOW()
         WHERE id = $1 AND kind = 'charity'`,
        [id, JSON.stringify(bio)]
      );
      return rowCount === 1;
    },

    async listForReview() {
      const { rows } = await getPool().query(
        `SELECT id, kind, public_name, public_summary, xrpl_account, public_listing,
                status, private_data, private_nonce, private_auth_tag, created_at, updated_at, flagged_at
         FROM applications
         ORDER BY created_at DESC
         LIMIT 100`
      );
      return rows;
    },

    async getForReview(id) {
      const { rows } = await getPool().query(
        `SELECT id, kind, public_name, public_summary, xrpl_account, public_listing,
                status, private_data, private_nonce, private_auth_tag, created_at, updated_at, flagged_at,
                public_bio
         FROM applications
         WHERE id = $1`,
        [id]
      );
      return rows[0] || null;
    },

    async review(id, status, reviewerId, publicProfile = null) {
      const client = await getPool().connect();
      try {
        await client.query('BEGIN');
        const selected = await client.query(
          'SELECT status FROM applications WHERE id = $1 FOR UPDATE',
          [id]
        );
        if (!selected.rows.length) {
          await client.query('ROLLBACK');
          return null;
        }

        const previousStatus = selected.rows[0].status;
        const transitions = {
          submitted: ['in_review'],
          in_review: ['verified', 'rejected'],
          rejected: ['in_review'],
          verified: ['in_review'],
        };
        if (!transitions[previousStatus]?.includes(status)) {
          await client.query('ROLLBACK');
          return { conflict: true, status: previousStatus };
        }

        const updated = await client.query(
          `UPDATE applications
           SET status = $2,
               public_name = $3,
               public_summary = $4,
               xrpl_account = $5,
               updated_at = NOW()
           WHERE id = $1
           RETURNING id, kind, public_name, status, updated_at`,
          [
            id,
            status,
            publicProfile?.name || '',
            publicProfile?.summary || '',
            publicProfile?.account || null,
          ]
        );
        await client.query(
          `INSERT INTO application_status_events
             (application_id, from_status, to_status, reviewer_id)
           VALUES ($1, $2, $3, $4)`,
          [id, previousStatus, status, reviewerId]
        );
        await client.query('COMMIT');
        return updated.rows[0];
      } catch (error) {
        try {
          await client.query('ROLLBACK');
        } catch (rollbackError) {
          throw new AggregateError(
            [error, rollbackError],
            'Application review and rollback both failed.'
          );
        }
        throw error;
      } finally {
        client.release();
      }
    },
  };
}

module.exports = { createApplicationStore };
