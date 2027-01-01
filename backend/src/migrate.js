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
  const upgraded = "EXISTS (SELECT 1 FROM schema_migrations WHERE filename = '" + TAGS_CHECK_MIGRATION + "')";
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

// A missing 046 ledger row is recovered from the 046 constraint,
// or by a nullable destination_tag together with a cleared destination tag.
const INIT_LEDGER = `DO $$
DECLARE
  deleted BOOLEAN;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = current_schema() AND c.relname = 'schema_migrations') THEN
    CREATE TABLE IF NOT EXISTS schema_migrations (
      filename   TEXT PRIMARY KEY,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  END IF;
  IF to_regclass('charity_needs') IS NOT NULL THEN
    IF EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass('charity_needs')
               AND attname = 'destination_tag' AND NOT attisdropped AND NOT attnotnull) THEN
      EXECUTE 'SELECT EXISTS (SELECT 1 FROM charity_needs WHERE destination_tag IS NULL'
        || ' AND status = ''withdrawn'' AND item = ''Deleted'' AND description = ''Deleted'')' INTO deleted;
    END IF;
    IF COALESCE(deleted, FALSE) OR EXISTS (
      SELECT 1 FROM pg_constraint WHERE conrelid = to_regclass('charity_needs')
        AND conname = 'charity_needs_destination_tag_required'
    ) THEN
      INSERT INTO schema_migrations (filename) VALUES ('046_need_destination_tag_check.sql') ON CONFLICT (filename) DO NOTHING;
    END IF;
  END IF;
END $$`;


// Return top-level SQL statements with their positions, ignoring comments, strings and dollar quotes.
function statements(sql) {
  const out = [];
  let start = 0, i = 0;
  while (i < sql.length) {
    const c = sql[i], n = sql[i + 1];
    if (c === '-' && n === '-') {
      const e = sql.indexOf('\n', i + 2);
      i = e < 0 ? sql.length : e + 1;
    } else if (c === '/' && n === '*') {
      let depth = 1; i += 2;
      while (i < sql.length && depth) {
        if (sql[i] === '/' && sql[i + 1] === '*') { depth++; i += 2; }
        else if (sql[i] === '*' && sql[i + 1] === '/') { depth--; i += 2; }
        else i++;
      }
    } else if (c === "'" || c === '"') {
      const escape = c === "'" && /[eE]/.test(sql[i - 1] || '') && !/[A-Za-z0-9_]/.test(sql[i - 2] || '');
      i++;
      while (i < sql.length) {
        if (escape && sql[i] === '\\') { i += 2; continue; }
        if (sql[i] === c) {
          if (sql[i + 1] === c) { i += 2; continue; }
          i++; break;
        }
        i++;
      }
    } else if (c === '$' && !/[A-Za-z0-9_]/.test(sql[i - 1] || '') && /^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$/.test(sql.slice(i, i + 100))) {
      const tag = sql.slice(i).match(/^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$/)[0];
      const e = sql.indexOf(tag, i + tag.length);
      i = e < 0 ? sql.length : e + tag.length;
    } else if (c === ';') {
      out.push({ start, end: i + 1 });
      start = ++i;
    } else i++;
  }
  if (start < sql.length) out.push({ start, end: sql.length });
  return out.map(({ start, end }) => {
    // Only the beginning of a statement identifies transaction control.
    let text = sql.slice(start, end);
    for (;;) {
      text = text.trimStart();
      if (text.startsWith('--')) {
        const e = text.indexOf('\n');
        text = e < 0 ? '' : text.slice(e + 1);
      } else if (text.startsWith('/*')) {
        const e = text.indexOf('*/');
        text = e < 0 ? '' : text.slice(e + 2);
      } else break;
    }
    return { start, end, text: text === ';' ? '' : text };
  });
}
// Files with their own transaction keep their BEGIN; delay their final COMMIT until the ledger row is written.
function migrationTransaction(sql, filename) {
  const all = statements(sql);
  const control = all.filter(({ text }) => /^(BEGIN|START\s+TRANSACTION|COMMIT|END|ROLLBACK|ABORT)\b/i.test(text));
  if (!control.length) return { sql, own: false };
  const nonempty = all.filter(({ text }) => text);
  if (control.length === 2 && control[0] === nonempty[0] && control[1] === nonempty[nonempty.length - 1]
      && /^(BEGIN|START\s+TRANSACTION)\b/i.test(control[0].text)
      && /^(COMMIT|END)\b/i.test(control[1].text)) {
    const last = control[1];
    return { sql: sql.slice(0, last.start) + sql.slice(last.end), own: true };
  }
  throw new Error('Migration ' + filename + ' must use a single enclosing transaction.');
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
  let heldError;
  try {
    await client.query('SELECT pg_advisory_lock($1)', [MIGRATION_LOCK_KEY]);
    locked = true;
    await client.query(INIT_LEDGER);
    const migrationFiles = (await fs.readdir(migrationsDirectory))
      .filter((file) => file.endsWith('.sql'))
      .sort();
    for (const migrationFile of migrationFiles) {
      let migration = await fs.readFile(path.join(migrationsDirectory, migrationFile), 'utf8');
      if (migrationFile === TAGS_MIGRATION && migrationFiles.includes(TAGS_CHECK_MIGRATION)) {
        migration = preserveClearedDestinationTags(migration);
      }
      const transaction = migrationTransaction(migration, migrationFile);
      try {
        if (!transaction.own) await client.query('BEGIN');
        await client.query(transaction.sql);
        await client.query('INSERT INTO schema_migrations (filename) VALUES ($1) ON CONFLICT (filename) DO NOTHING', [migrationFile]);
        await client.query('COMMIT');
      } catch (error) {
        try {
          await client.query('ROLLBACK');
        } catch (rollbackError) {
          heldError = rollbackError;
        }
        throw error;
      }
      if (migrationFile === '043_pro_confidentiality_acceptances.sql') {
        // Reuse the connection that holds the migration lock: the boot pool may have only one.
        const heldClient = {
          query: (...args) => client.query(...args),
          release(error) { if (error) heldError = error; },
        };
        const held = { query: heldClient.query, connect: async () => heldClient, totalCount: 1 };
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
    if (!releaseError && heldError) {
      releaseError = heldError instanceof Error ? heldError : new Error('Database migration cleanup failed to release its lock.');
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
