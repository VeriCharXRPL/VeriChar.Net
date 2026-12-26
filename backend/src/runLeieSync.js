'use strict';

/**
 * CLI for the HHS-OIG LEIE sync (npm run leie:sync). Built for a Render Cron Job (monthly,
 * after OIG posts UPDATED.csv), safe to run by hand:
 *
 *   node src/runLeieSync.js [--file UPDATED.csv]
 *
 * 1. Applies migrations (idempotent).
 * 2. Downloads https://oig.hhs.gov/exclusions/downloadables/UPDATED.csv (official host only,
 *    https, no redirects, size cap) or reads --file / LEIE_FILE, checks the exact header,
 *    and replaces leie_exclusion_keys in one transaction, with provenance (SHA-256, record
 *    count) in registry_sync_runs (dataset 'leie').
 * The care screening gate refuses every care route with 503 once the last successful sync is
 * older than 45 days, so a failed run fails closed.
 * Output: one JSON line (status, record count, SHA-256 or error code). Never names or NPIs.
 * Exit codes: 0 success, 1 failure.
 */

const { Pool } = require('pg');
const { runMigrations } = require('./migrate');
const { syncLeie, assertLeieUrl, LEIE_URL } = require('./careScreening');

function parseArgs(argv) {
  const args = { file: null };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--file') {
      const value = argv[i + 1];
      if (!value || value.startsWith('--')) throw new Error('--file needs a value');
      args.file = value;
      i += 1;
    } else throw new Error('unknown argument ' + argv[i]);
  }
  return args;
}

async function main(argv = process.argv.slice(2), {
  env = process.env, log = (line) => process.stdout.write(line + '\n'), fetchImpl = globalThis.fetch, now = Date.now, pool: injectedPool,
} = {}) {
  let pool = injectedPool;
  try {
    const args = parseArgs(argv);
    if (!pool) {
      if (!env.DATABASE_URL) throw new Error('DATABASE_URL is required');
      pool = new Pool({ connectionString: env.DATABASE_URL, ssl: env.DATABASE_SSL === 'false' ? false : { rejectUnauthorized: true }, max: 2 });
    }
    await runMigrations({ pool, log: () => {} });
    const filePath = args.file || env.LEIE_FILE || null;
    const url = env.LEIE_URL || LEIE_URL;
    if (!filePath) assertLeieUrl(url);
    const result = await syncLeie({ pool, fetchImpl, now, trigger: 'cron', filePath, url });
    log(JSON.stringify({ dataset: 'leie', ...result }));
    return { code: result.status === 'success' ? 0 : 1 };
  } catch (error) {
    log(JSON.stringify({ dataset: 'leie', status: 'failed', error: error && error.message ? String(error.message).slice(0, 120) : 'error' }));
    return { code: 1 };
  } finally {
    if (pool && !injectedPool) await pool.end();
  }
}

if (require.main === module) {
  main().then(({ code }) => { process.exitCode = code; });
}

module.exports = { main, parseArgs };
