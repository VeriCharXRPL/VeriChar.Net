'use strict';

const { confidentialityFingerprintRecord } = require('./proConfidentiality');

async function scrubAcceptance(client, record) {
  const { fingerprint, keyId } = confidentialityFingerprintRecord(record.account);
  const updated = await client.query(
    "UPDATE pro_confidentiality_acceptances SET member_id = NULL, account = NULL, accepted_text = NULL, platform = NULL, " +
    "account_fingerprint = $4, account_fingerprint_key_id = $5, scrubbed_at = NOW() WHERE member_id = $1 AND version = $2 AND text_sha256 = $3",
    [record.member_id, record.version, record.text_sha256, fingerprint, keyId]);
  if (updated.rowCount !== 1) throw new Error('confidentiality acceptance could not be scrubbed');
}

// $1 member, $2 wallet, $3 the member's application.
const relatedNeed = '(n.application_id = $3'
  + ' OR n.claimed_by_member_id = $1'
  + ' OR (n.claimed_by_member_id IS NULL AND n.vendor_address = $2)'
  + ' OR EXISTS (SELECT 1 FROM veripro_jobs j WHERE j.need_id = n.id'
  + ' AND (j.poster_member_id = $1 OR j.accepted_pro_id = $1)))';

async function lockMemberClaims(client, id) {
  await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['veripro_claim:' + id]);
}

async function memberDeletionPreview(client, id, { lock = false } = {}) {
  // Serialize with claims and job posts by this member, before taking row locks.
  if (lock) await lockMemberClaims(client, id);
  const found = await client.query(
    'SELECT id, organization_name, xrpl_address, application_id FROM veripro_members WHERE id = $1 AND deleted_at IS NULL'
      + (lock ? ' FOR UPDATE' : ''), [id]);
  const m = found.rows[0];
  if (!m) return null;
  let wallet = m.xrpl_address;
  try { wallet = require('./proConfidentiality').normalizeConfidentialityAddress(wallet); } catch { /* keep legacy value */ }
  if (lock) {
    // Same lock order as releasing a claim: release keys, gift starts, then the need.
    await client.query(
      'SELECT id, pg_advisory_xact_lock(hashtext($4 || id::text)) FROM '
      + '(SELECT n.id FROM charity_needs n WHERE ' + relatedNeed + ' ORDER BY n.id) ordered',
      [m.id, wallet, m.application_id, 'release_keys:']);
    await client.query(
      'SELECT id, pg_advisory_xact_lock(hashtext($4 || id::text)) FROM '
      + '(SELECT n.id FROM charity_needs n WHERE ' + relatedNeed + ' ORDER BY n.id) ordered',
      [m.id, wallet, m.application_id, 'donor_gift:']);
    // Linking an escrow takes the same lock on the need before it inserts.
    await client.query(
      'SELECT n.id FROM charity_needs n WHERE ' + relatedNeed + ' ORDER BY n.id FOR UPDATE',
      [m.id, wallet, m.application_id]);
  }
  const { rows } = await client.query(
    [
      'WITH claimed AS (',
      '  SELECT n.id, n.status, n.withdrawn_at FROM charity_needs n',
      '   WHERE n.claimed_by_member_id = $1',
      '      OR (n.claimed_by_member_id IS NULL AND n.vendor_address = $2)',
      '      OR n.id IN (SELECT j.need_id FROM veripro_jobs j WHERE j.accepted_pro_id = $1)',
      ')',
      'SELECT',
      ' (SELECT count(*)::int FROM veripro_jobs WHERE poster_member_id = $1) AS posted_jobs,',
      " (SELECT count(*)::int FROM claimed c WHERE c.status = 'open' AND c.withdrawn_at IS NULL" +
      " AND NOT EXISTS (SELECT 1 FROM charity_need_escrows e WHERE e.need_id = c.id AND e.status IN ('released','refunded'))) AS active_claims,",
      " (SELECT count(*)::int FROM charity_need_escrows e JOIN charity_needs n ON n.id = e.need_id"
      + " WHERE e.status = 'funded' AND (" + relatedNeed.replaceAll('$2', '$4')
      + " OR e.escrow_owner = $4 OR e.destination = $4)) AS funded_escrows,",
      ' (SELECT count(*)::int FROM pro_confidentiality_acceptances WHERE member_id = $1) AS acceptances',
    ].join(' '), [m.id, m.xrpl_address, m.application_id, wallet]);
  const c = rows[0];
  const summary = {
    memberId: m.id,
    member: m.organization_name,
    wallet: m.xrpl_address,
    activeClaims: c.active_claims,
    fundedEscrows: c.funded_escrows,
    postedJobs: c.posted_jobs,
    confidentialityAcceptances: c.acceptances,
    ...(c.funded_escrows > 0 ? { deletionBlocker: 'active_escrow_pending' } : {}),
  };
  return lock ? { ...summary, applicationId: m.application_id } : summary;
}

// The caller owns the transaction.
async function deletePgMember(client, id) {
  const m = await memberDeletionPreview(client, id, { lock: true });
  if (!m) return false;
  if (m.fundedEscrows > 0) throw activeEscrowError();
  let wallet = m.wallet;
  try { wallet = require('./proConfidentiality').normalizeConfidentialityAddress(wallet); } catch { /* keep legacy value */ }
  const addresses = [...new Set([m.wallet, wallet])];
  const claims = await client.query(
    `SELECT n.id FROM charity_needs n
       LEFT JOIN veripro_jobs j ON j.need_id = n.id
      WHERE (n.claimed_by_member_id = $1
             OR j.accepted_pro_id = $1
             OR (n.claimed_by_member_id IS NULL AND n.vendor_address = ANY($2::text[])
                 AND (j.need_id IS NULL OR j.poster_member_id <> $1)))
        AND NOT EXISTS (SELECT 1 FROM charity_need_escrows e WHERE e.need_id = n.id)
        AND NOT EXISTS (SELECT 1 FROM donor_gift_requests g WHERE g.need_id = n.id)
        AND NOT EXISTS (SELECT 1 FROM care_voucher_blocks c WHERE c.need_id = n.id)
      ORDER BY n.id`, [id, addresses]);
  const { releasePgClaim } = require('./charityPortalStore');
  for (const claim of claims.rows) {
    const released = await releasePgClaim(client, claim.id, { deletedMember: true }, 'Deleted', 'wallet', Date.now());
    if (released && !released.conflict) {
      await client.query(
        `UPDATE veripro_jobs SET accepted_pro_id = NULL, job_status = 'open', accepted_at = NULL, updated_at = NOW()
          WHERE need_id = $1 AND accepted_pro_id = $2 AND job_status = 'accepted'`, [claim.id, id]);
    }
  }

  // Retained audit records keep ledger addresses but not the member's name.
  await client.query(
    `UPDATE charity_needs n
        SET vendor_name = CASE WHEN n.vendor_address IS NOT NULL THEN 'Deleted' ELSE n.vendor_name END,
            claimed_by_member_id = NULL,
            updated_at = NOW()
      WHERE (n.claimed_by_member_id = $1
             OR EXISTS (SELECT 1 FROM veripro_jobs j WHERE j.need_id = n.id AND j.accepted_pro_id = $1)
             OR (n.claimed_by_member_id IS NULL AND n.vendor_address = ANY($2::text[])
                 AND NOT EXISTS (SELECT 1 FROM veripro_jobs j WHERE j.need_id = n.id AND j.poster_member_id = $1)))`,
    [id, addresses]);

  // Keep the accepting professional's reference so they can see that the job was cancelled.
  const withdrawn = await client.query(
    `UPDATE veripro_jobs j
        SET job_status = 'cancelled', poster_member_id = NULL, job_title = 'Deleted', scope_summary = 'Deleted',
            jurisdiction = 'Deleted', updated_at = NOW()
      WHERE j.poster_member_id = $1
        AND j.job_status IN ('open', 'accepted', 'cancelled')
        AND NOT EXISTS (SELECT 1 FROM charity_need_escrows e WHERE e.need_id = j.need_id)
        AND NOT EXISTS (SELECT 1 FROM donor_gift_requests g WHERE g.need_id = j.need_id)
        AND NOT EXISTS (SELECT 1 FROM care_voucher_blocks c WHERE c.need_id = j.need_id)
      RETURNING j.need_id`, [id]);
  if (m.applicationId) {
    const unfinished = await client.query(
      `SELECT n.id AS need_id FROM charity_needs n
        WHERE n.application_id = $1
          AND NOT EXISTS (SELECT 1 FROM veripro_jobs j WHERE j.need_id = n.id)
          AND NOT EXISTS (SELECT 1 FROM charity_need_escrows e WHERE e.need_id = n.id)
          AND NOT EXISTS (SELECT 1 FROM donor_gift_requests g WHERE g.need_id = n.id)
          AND NOT EXISTS (SELECT 1 FROM care_voucher_blocks c WHERE c.need_id = n.id)
          AND EXISTS (SELECT 1 FROM applications a WHERE a.id = n.application_id AND a.kind = 'veripro_member')`,
      [m.applicationId]);
    withdrawn.rows.push(...unfinished.rows);
  }
  if (withdrawn.rows.length) {
    await client.query(
      `UPDATE charity_needs
          SET status = 'withdrawn', withdrawn_at = COALESCE(withdrawn_at, NOW()),
              item = 'Deleted', description = 'Deleted', claimed_area = NULL, postal_code = NULL,
              vendor_name = NULL, vendor_address = NULL, vendor_destination_tag = NULL, destination_tag = NULL,
              claimed_by_member_id = NULL, claimed_at = NULL, updated_at = NOW()
        WHERE id = ANY($1::uuid[])`, [withdrawn.rows.map((r) => r.need_id)]);
    for (const row of withdrawn.rows) {
      await client.query("SELECT set_config('verichar.release_claim', $1, true)", [row.need_id]);
      await client.query("DELETE FROM need_release_keys WHERE need_id = $1 AND role = 'vendor'", [row.need_id]);
    }
    await client.query("SELECT set_config('verichar.release_claim', '', true)");
  }

  const records = await client.query(
    'SELECT member_id, account, version, text_sha256 FROM pro_confidentiality_acceptances WHERE member_id = $1 FOR UPDATE', [id]);
  for (const record of records.rows) await scrubAcceptance(client, record);

  if (m.applicationId) {
    const app = await client.query(
      "UPDATE applications SET public_name = 'Deleted', public_summary = '', xrpl_account = NULL, " +
      "public_listing = FALSE, status = 'rejected', private_data = ''::bytea, private_nonce = ''::bytea, " +
      "private_auth_tag = ''::bytea, public_bio = NULL, wallet_link_hash = NULL, contact_email_hash = NULL, " +
      "wallet_proof_at = NULL, wallet_proof_account = NULL, flag_reasons = NULL, accepted_screening_reasons = NULL, " +
      "updated_at = NOW() WHERE id = $1 AND kind = 'veripro_member' RETURNING id", [m.applicationId]);
    if (app.rowCount) await client.query('DELETE FROM charity_sessions WHERE application_id = $1', [m.applicationId]);
  }

  await client.query(
    `DELETE FROM charity_sessions s USING applications a
      WHERE a.id = s.application_id AND a.kind = 'veripro_member'
        AND s.xrpl_account = ANY($1::text[])`, [addresses]);

  // Needs with an escrow keep their events as the public ledger audit trail.
  await client.query(
    `UPDATE charity_need_events ev
        SET actor_account = 'Deleted'
      WHERE ev.actor_account = ANY($1::text[])
        AND NOT EXISTS (SELECT 1 FROM charity_need_escrows e WHERE e.need_id = ev.need_id)`, [addresses]);
  await client.query(
    `UPDATE charity_need_events ev
        SET details = ev.details - 'claimedByMemberId'
      WHERE ev.action = 'claim_released' AND ev.details ->> 'claimedByMemberId' = $1
        AND NOT EXISTS (SELECT 1 FROM charity_need_escrows e WHERE e.need_id = ev.need_id)`, [id]);

  const remaining = await client.query('SELECT 1 FROM veripro_jobs WHERE poster_member_id = $1 LIMIT 1', [id]);
  if (remaining.rows.length) {
    // Posted jobs must retain a reference to their poster; the remaining row holds no personal data.
    await client.query('UPDATE veripro_jobs SET accepted_pro_id = NULL WHERE accepted_pro_id = $1', [id]);
    await client.query(
      "UPDATE veripro_members SET deleted_at = NOW(), organization_name = 'Deleted', xrpl_address = NULL, " +
      "application_id = NULL, status = 'rejected', jurisdiction = '', public_record_match = 'revoked', " +
      "public_record_id = '', public_record_source_url = NULL, contact_email = '', contact_email_verified = FALSE, " +
      "contact_email_verified_at = NULL, email_challenge_hash = NULL, email_challenge_expires_at = NULL, " +
      "sanctions_result = 'unscreened', sanctions_screened_at = NULL, verified_by = NULL, verified_at = NULL, " +
      "rejection_reason = NULL, payout_min_usd = NULL, payout_max_usd = NULL, updated_at = NOW() WHERE id = $1", [id]);
  } else {
    await client.query('DELETE FROM veripro_members WHERE id = $1', [id]);
  }
  return true;
}

async function linkedPgMembers(client, address) {
  const { normalizeConfidentialityAddress } = require('./proConfidentiality');
  const comparable = (value) => {
    try { return normalizeConfidentialityAddress(value); } catch { return value; }
  };
  const wanted = comparable(address);
  const candidates = await client.query(
    "SELECT id, xrpl_address FROM veripro_members WHERE deleted_at IS NULL AND (xrpl_address = $1 "
      + "OR left(xrpl_address, 1) IN ('X', 'T') OR xrpl_address <> btrim(xrpl_address)) ORDER BY id", [wanted]);
  for (const c of candidates.rows) {
    if (comparable(c.xrpl_address) === wanted) await lockMemberClaims(client, c.id);
  }
  const exact = await client.query(
    'SELECT id FROM veripro_members WHERE xrpl_address = $1 AND deleted_at IS NULL ORDER BY id FOR UPDATE', [wanted]);
  // Include legacy alternate encodings of the same wallet.
  const { rows } = await client.query(
    "SELECT id, xrpl_address FROM veripro_members WHERE deleted_at IS NULL AND xrpl_address <> $1 "
    + "AND (left(xrpl_address, 1) IN ('X', 'T') OR xrpl_address <> btrim(xrpl_address)) ORDER BY id FOR UPDATE", [wanted]);
  return [...exact.rows, ...rows.filter((r) => comparable(r.xrpl_address) === wanted)].map((r) => r.id);
}

async function scrubOrphanedAcceptances(pool) {
  const condition = 'account_fingerprint IS NULL AND NOT EXISTS (SELECT 1 FROM veripro_members m ' +
    'WHERE m.id = pro_confidentiality_acceptances.member_id AND m.deleted_at IS NULL)';
  const exists = await pool.query('SELECT 1 FROM pro_confidentiality_acceptances WHERE ' + condition + ' LIMIT 1');
  if (!exists || !exists.rows || !exists.rows.length) return 0;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      'SELECT member_id, account, version, text_sha256 FROM pro_confidentiality_acceptances WHERE ' + condition + ' FOR UPDATE');
    for (const row of rows) await scrubAcceptance(client, row);
    await client.query('COMMIT');
    return rows.length;
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

async function purgeExpiredConfidentiality(pool) {
  // Session locks must stay on one connection; the migration pool has only one.
  const borrowed = typeof pool.connect === 'function' && typeof pool.totalCount === 'number';
  const client = borrowed ? await pool.connect() : pool;
  const lock = "hashtextextended('veripro_confidentiality_purge:' || COALESCE(current_schema(), ''), 0)";
  let locked = false;
  let broken = false;
  try {
    try {
      const result = await client.query('SELECT pg_try_advisory_lock(' + lock + ') AS locked');
      locked = Boolean(result && result.rows && result.rows[0] && result.rows[0].locked);
    } catch (error) {
      broken = true;
      throw error;
    }
    if (!locked) return 0;
    return await purgeConfidentialityBatches(client);
  } finally {
    try {
      if (locked) {
        try {
          await client.query('SELECT pg_advisory_unlock(' + lock + ')');
        } catch (error) {
          broken = true;
          throw error;
        }
      }
    } finally {
      if (borrowed) client.release(broken || undefined);
    }
  }
}

async function purgeConfidentialityBatches(pool) {
  const batchSize = 1000;
  let total = 0;
  for (;;) {
    const result = await pool.query(
      `DELETE FROM pro_confidentiality_acceptances
        WHERE ctid = ANY(ARRAY(
          SELECT ctid FROM pro_confidentiality_acceptances
           WHERE account_fingerprint IS NOT NULL AND scrubbed_at < NOW() - INTERVAL '7 years'
           LIMIT $1
        ))`, [batchSize]);
    const count = result && result.rowCount ? result.rowCount : 0;
    total += count;
    if (count < batchSize) return total;
  }
}

function scheduleConfidentialityPurge(purge, { log = console.error, intervalMs = 24 * 60 * 60 * 1000 } = {}) {
  let running = false;
  const timer = setInterval(async () => {
    if (running) return;
    running = true;
    try {
      await purge();
    } catch (error) {
      const kind = error && error.code != null ? error.code
        : error && error.name ? error.name : 'Error';
      const safe = /^[A-Za-z0-9_]{1,64}$/.test(String(kind)) ? String(kind) : 'Error';
      log('Confidentiality fingerprint purge failed: ' + safe);
    } finally {
      running = false;
    }
  }, intervalMs);
  timer.unref();
  return timer;
}

function activeEscrowError() {
  return Object.assign(new Error('active_escrow_pending'), { code: 'active_escrow_pending', status: 409 });
}

module.exports = { deletePgMember, memberDeletionPreview, scrubOrphanedAcceptances, linkedPgMembers, activeEscrowError, purgeExpiredConfidentiality, scheduleConfidentialityPurge };
