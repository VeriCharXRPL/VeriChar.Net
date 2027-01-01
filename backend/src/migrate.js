'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');
const { Pool } = require('pg');

const MIGRATIONS_DIRECTORY = path.join(__dirname, '..', 'migrations');

function createMigrationPool(connectionString = process.env.DATABASE_URL) {
  return new Pool({
    connectionString,
    ssl: process.env.DATABASE_SSL === 'false' ? false : { rejectUnauthorized: true },
    max: 1,
  });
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
  try {
    const migrationFiles = (await fs.readdir(migrationsDirectory))
      .filter((file) => file.endsWith('.sql'))
      .sort();
    for (const migrationFile of migrationFiles) {
      const migration = await fs.readFile(path.join(migrationsDirectory, migrationFile), 'utf8');
      await db.query(migration);
      if (migrationFile === '043_pro_confidentiality_acceptances.sql') {
        await require('./veriproDeletion').scrubOrphanedAcceptances(db);
        await require('./veriproDeletion').purgeExpiredConfidentiality(db);
      }
      applied.push(migrationFile);
      log(`Database migration ${migrationFile} applied.`);
    }
  } finally {
    if (!pool) await db.end();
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
