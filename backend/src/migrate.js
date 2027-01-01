'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');
const { Pool } = require('pg');

const MIGRATIONS_DIRECTORY = path.join(__dirname, '..', 'migrations');
// Arbitrary constant key for the migration advisory lock ('verichar' bytes, truncated).
const MIGRATION_LOCK_KEY = 7283419052;

function createMigrationPool(connectionString = process.env.DATABASE_URL) {
  return new Pool({
    connectionString,
    ssl: process.env.DATABASE_SSL === 'false' ? false : { rejectUnauthorized: true },
    max: 1,
  });
}

const TAGS_MIGRATION = '008_need_destination_tags.sql';
const TAGS_CHECK_MIGRATION = '046_need_destination_tag_check.sql';

// Keep the shipped 008 file unchanged. Once 046 has replaced its NOT NULL rule,
// rerunning 008 must neither restore cleared tags nor restore the old rule.
function preserveClearedDestinationTags(sql) {
  const upgraded = "EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'charity_needs'::regclass"
    + " AND conname = 'charity_needs_destination_tag_required')";
  const backfill = '    WHERE destination_tag IS NULL ORDER BY created_at, id';
  const notNull = 'ALTER TABLE charity_needs ALTER COLUMN destination_tag SET NOT NULL;';
  if (!sql.includes(backfill) || !sql.includes(notNull)) {
    throw new Error('Migration 008 does not contain the expected destination tag statements.');
  }
  return sql
    .replace(backfill, () => '    WHERE destination_tag IS NULL'
      + " AND NOT (status = 'withdrawn' AND item = 'Deleted' AND description = 'Deleted' AND " + upgraded + ')'
      + ' ORDER BY created_at, id')
    .replace(notNull, () => 'DO $$ BEGIN IF NOT ' + upgraded + ' THEN ' + notNull + ' END IF; END $$;');
}

/**
 * Apply every migrations/*.sql file in name order. Each file is idempotent
 * (IF NOT EXISTS / IF EXISTS), so this is safe to run on every boot.
 */
async function runMigrations({
  connectionString = process.env.DATABASE_URL,
  pool,
  migrationsDirectory = MIGRATIONS_DIRECTORY,
  log = console.log,
} = {}) {
  if (!pool && !connectionString) {
    throw new Error('DATABASE_URL is required to run migrations.');
  }
  const db = pool || createMigrationPool(connectionString);
  const applied = [];
  // One migration run at a time across processes: a session-level advisory lock held on one
  // dedicated connection for the whole run, and always released before that connection goes back.
  // A real pool hands out a dedicated client so the session lock stays on one connection.
  // A plain client or query-only handle is used directly.
  const client = typeof db.connect === 'function' && typeof db.release !== 'function' && typeof db.totalCount === 'number'
    ? await db.connect()
    : db;
  let locked = false;
  try {
    await client.query('SELECT pg_advisory_lock($1)', [MIGRATION_LOCK_KEY]);
    locked = true;
    const migrationFiles = (await fs.readdir(migrationsDirectory))
      .filter((file) => file.endsWith('.sql'))
      .sort();
    for (const migrationFile of migrationFiles) {
      let migration = await fs.readFile(path.join(migrationsDirectory, migrationFile), 'utf8');
      if (migrationFile === TAGS_MIGRATION && migrationFiles.includes(TAGS_CHECK_MIGRATION)) {
        migration = preserveClearedDestinationTags(migration);
      }
      await client.query(migration);
      if (migrationFile === '043_pro_confidentiality_acceptances.sql') {
        // Reuse the connection that holds the migration lock: the boot pool may have only one.
        const held = { query: (...args) => client.query(...args), connect: async () => ({ query: (...args) => client.query(...args), release() {} }) };
        await require('./veriproDeletion').scrubOrphanedAcceptances(held);
        await require('./veriproDeletion').purgeExpiredConfidentiality(held);
      }
      applied.push(migrationFile);
      log(`Database migration ${migrationFile} applied.`);
    }
  } finally {
    let releaseError;
    if (locked) {
      try {
        await client.query('SELECT pg_advisory_unlock($1)', [MIGRATION_LOCK_KEY]);
      } catch (error) {
        releaseError = error;
      }
    }
    // If the unlock failed, destroy the connection so the session (and its lock) ends.
    if (client !== db && typeof client.release === 'function') client.release(releaseError);
    if (!pool) await db.end();
    if (releaseError) throw releaseError;
  }
  return applied;
}

if (require.main === module) {
  runMigrations().catch((error) => {
    console.error(`Database migration failed: ${error.message}`);
    process.exitCode = 1;
  });
}

module.exports = { MIGRATIONS_DIRECTORY, runMigrations, createMigrationPool };
