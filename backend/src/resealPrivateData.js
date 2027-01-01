'use strict';

const appData = require('./applicationData');

// Every place that stores values sealed by applicationData.encryptPrivateData.
// Only applications rows are bound to their id and kind.
const STORES = [
  { table: 'applications', data: 'private_data', nonce: 'private_nonce', tag: 'private_auth_tag', bound: true },
  { table: 'application_review_events', data: 'note_data', nonce: 'note_nonce', tag: 'note_auth_tag', bound: false },
  { table: 'charity_xaman_requests', data: 'ein_data', nonce: 'ein_nonce', tag: 'ein_auth_tag', bound: false },
  { table: 'delivery_location_evidence', data: 'sealed_data', nonce: 'sealed_nonce', tag: 'sealed_auth_tag', bound: false },
];

/**
 * Rewrite legacy (version 1 or no header) sealed values as version 2, in small batches.
 * Each update only writes if the row is unchanged since it was read. Rows already in version 2
 * are not selected, so the sweep can be stopped and started again at any time.
 */
async function resealLegacyPrivateData(pool, {
  key,
  previousKey,
  batchSize = 100,
  log = console.log,
} = {}) {
  if (!Number.isInteger(batchSize) || batchSize < 1 || batchSize > 1000) throw new Error('invalid reseal batch size');
  const counts = { resealed: 0, unreadable: 0, skipped: 0 };
  const current = key === undefined ? appData.getApplicationDataKey() : key;
  // Validate the previous key before touching any row.
  appData.getPreviousApplicationDataKey(previousKey, current);
  const ownsClient = typeof pool.connect === 'function' && typeof pool.totalCount === 'number';
  const client = ownsClient ? await pool.connect() : pool;
  try {
    for (const store of STORES) {
      const { table, data, nonce, tag } = store;
      let after = null;
      for (;;) {
        const params = [batchSize];
        let cursor = '';
        if (after !== null) {
          params.push(after);
          cursor = ' AND id > $2';
        }
        const { rows } = await client.query(
          `SELECT id, ${store.bound ? 'kind, ' : ''}${data} AS private_data, ${nonce} AS private_nonce, ${tag} AS private_auth_tag
             FROM ${table}
            WHERE ${data} IS NOT NULL AND octet_length(${data}) > 0
              AND substring(${data} FROM 1 FOR 4) <> decode('56434b02', 'hex')${cursor}
            ORDER BY id
            LIMIT $1`,
          params,
        );
        if (!rows.length) break;
        for (const row of rows) {
          let sealed;
          try {
            const value = appData.decryptPrivateData(row, current, previousKey);
            sealed = appData.encryptPrivateData(value, current, store.bound ? { id: row.id, kind: row.kind } : null);
          } catch {
            counts.unreadable += 1;
            continue;
          }
          const values = [row.id, sealed.data, sealed.nonce, sealed.authTag, row.private_data, row.private_nonce, row.private_auth_tag];
          let kindCheck = '';
          if (store.bound) {
            values.push(row.kind);
            kindCheck = ' AND kind = $8';
          }
          const result = await client.query(
            `UPDATE ${table} SET ${data} = $2, ${nonce} = $3, ${tag} = $4
              WHERE id = $1 AND ${data} = $5
                AND ${nonce} IS NOT DISTINCT FROM $6 AND ${tag} IS NOT DISTINCT FROM $7${kindCheck}`,
            values,
          );
          if (result.rowCount === 1) counts.resealed += 1;
          else counts.skipped += 1;
        }
        after = rows[rows.length - 1].id;
        if (rows.length < batchSize) break;
      }
    }
  } finally {
    if (ownsClient) client.release();
  }
  if (counts.resealed || counts.unreadable || counts.skipped) {
    log(`Private data re-encryption: ${counts.resealed} rewritten, ${counts.unreadable} unreadable, ${counts.skipped} changed during the sweep.`);
  }
  return counts;
}

// Count remaining legacy values without reading or changing their contents.
async function countLegacyPrivateData(db) {
  const columns = STORES.map(({ table, data }) =>
    "(SELECT count(*)::int FROM " + table + " WHERE " + data + " IS NOT NULL AND octet_length(" + data + ") > 0"
    + " AND substring(" + data + " FROM 1 FOR 4) <> decode('56434b02', 'hex')) AS " + table);
  const { rows } = await db.query('SELECT ' + columns.join(', '));
  return rows[0];
}

module.exports = { resealLegacyPrivateData, countLegacyPrivateData };
