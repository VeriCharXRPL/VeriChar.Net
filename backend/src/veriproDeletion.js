'use strict';

const { confidentialityFingerprintRecord } = require('./proConfidentiality');

async function scrubAcceptance(client, record) {
  const { fingerprint, keyId } = confidentialityFingerprintRecord(record.account);
  const updated = await client.query(
    "UPDATE pro_confidentiality_acceptances SET member_id = NULL, account = NULL, accepted_text = NULL, platform = NULL, " +
    "account_fingerprint = $4, account_fingerprint_key_id = $5 WHERE member_id = $1 AND version = $2 AND text_sha256 = $3",
    [record.member_id, record.version, record.text_sha256, fingerprint, keyId]);
  if (updated.rowCount !== 1) throw new Error('confidentiality acceptance could not be scrubbed');
}

async function memberDeletionPreview(client, id, { lock = false } = {}) {
  const found = await client.query(
    'SELECT id, organization_name, xrpl_address, application_id FROM veripro_members WHERE id = $1 AND deleted_at IS NULL'
      + (lock ? ' FOR UPDATE' : ''), [id]);
  const m = found.rows[0];
  if (!m) return null;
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
      " (SELECT count(*)::int FROM charity_need_escrows e WHERE e.status = 'funded' AND (e.need_id IN (SELECT id FROM claimed)" +
      " OR e.need_id IN (SELECT j.need_id FROM veripro_jobs j WHERE j.poster_member_id = $1))) AS funded_escrows,",
      ' (SELECT count(*)::int FROM pro_confidentiality_acceptances WHERE member_id = $1) AS acceptances',
    ].join(' '), [m.id, m.xrpl_address]);
  const c = rows[0];
  const summary = {
    memberId: m.id,
    member: m.organization_name,
    wallet: m.xrpl_address,
    activeClaims: c.active_claims,
    fundedEscrows: c.funded_escrows,
    postedJobs: c.posted_jobs,
    confidentialityAcceptances: c.acceptances,
  };
  return lock ? { ...summary, applicationId: m.application_id } : summary;
}

// The caller owns the transaction.
async function deletePgMember(client, id) {
  const m = await memberDeletionPreview(client, id, { lock: true });
  if (!m) return false;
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

  if (m.postedJobs > 0) {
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

module.exports = { deletePgMember, memberDeletionPreview, scrubOrphanedAcceptances, linkedPgMembers };

