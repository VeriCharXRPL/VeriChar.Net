'use strict';

/**
 * CLI for the registry sync and re-screen (npm run registry:sync). Built for a Render
 * Cron Job, and safe to run by hand:
 *
 *   node src/runRegistrySync.js [--datasets ofac_sdn,pub78,auto_revocation,eo_bmf,sam_exclusions]
 *                               [--sam-file SAM_Exclusions_Public_Extract_V2_YYDDD.ZIP] [--no-rescreen]
 *
 * 1. Applies migrations (idempotent), so the cron never runs ahead of the schema.
 * 2. Downloads the requested public datasets (default: all five) into Postgres
 *    (registryDatasets.js). One sync at a time across the API and the cron (advisory lock).
 * 3. Re-screens every verified charity (charityRescreen.js) unless --no-rescreen. Changes
 *    are flagged for the reviewer; nothing is deleted and no status changes.
 *
 * SAM.gov Exclusions (npm run sam:sync) need SAM_GOV_API_KEY (a SAM.gov Public API Key; sent
 * only to api.sam.gov, never logged or stored) or a hand-downloaded extract in
 * SAM_EXCLUSIONS_FILE / --sam-file. Without either, that dataset fails closed
 * (sam_api_key_missing) and gift start stays blocked once the last snapshot goes stale.
 * Needs DATABASE_URL (and DATABASE_SSL like the API). Re-screening also needs
 * APPLICATION_DATA_KEY to read each charity's EIN and legal name; without it the run
 * stops after the download with exit code 1.
 * Output: one JSON line with counts and dataset results; no names, EINs, or contacts.
 * Exit codes: 0 all good, 2 a charity was flagged for review, 1 a download failed, the
 * re-screen failed closed, or another sync was already running.
 */

const { Pool } = require('pg');
const { runMigrations } = require('./migrate');
const { getApplicationDataKey } = require('./applicationData');
const {
  syncRegistryDatasets, createRegistryLookup, normalizeDatasetList, samOptionsFromEnv,
} = require('./registryDatasets');
const { createPgReviewStore } = require('./reviewStore');
const { rescreenVerifiedCharities } = require('./charityRescreen');

function parseArgs(argv) {
  const args = { rescreen: true, datasets: null, samFile: null };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--no-rescreen') args.rescreen = false;
    else if (argv[i] === '--sam-file') {
      const value = argv[i + 1];
      if (!value || value.startsWith('--')) throw new Error('--sam-file needs a value');
      args.samFile = value;
      i += 1;
    }
    else if (argv[i] === '--datasets') {
      const value = argv[i + 1];
      if (!value || value.startsWith('--')) throw new Error('--datasets needs a value');
      args.datasets = normalizeDatasetList(value.split(',').map((v) => v.trim()).filter(Boolean));
      i += 1;
    } else throw new Error(`unknown argument ${argv[i]}`);
  }
  return args;
}

async function main(argv = process.argv.slice(2), {
  env = process.env, log = (line) => process.stdout.write(`${line}\n`), fetchImpl = globalThis.fetch, now = Date.now, pool: injectedPool,
} = {}) {
  let pool = injectedPool;
  try {
    const args = parseArgs(argv);
    if (!pool) {
      if (!env.DATABASE_URL) throw new Error('DATABASE_URL is required');
      pool = new Pool({
        connectionString: env.DATABASE_URL,
        ssl: env.DATABASE_SSL === 'false' ? false : { rejectUnauthorized: true },
        max: 3,
      });
    }
    await runMigrations({ pool, log: () => {} });
    const sync = await syncRegistryDatasets({
      pool, datasets: args.datasets, trigger: 'cron', fetchImpl, now,
      sam: { ...samOptionsFromEnv(env), ...(args.samFile ? { filePath: args.samFile } : {}) },
    });
    if (sync.skipped) {
      log(JSON.stringify({ status: 'skipped', reason: sync.skipped }));
      return { code: 1 };
    }
    const failed = sync.results.filter((r) => r.status === 'failed');
    let rescreen = null;
    if (args.rescreen) {
      const dataKey = getApplicationDataKey(env.APPLICATION_DATA_KEY);
      rescreen = await rescreenVerifiedCharities({
        reviewStore: createPgReviewStore({ pool }), lookup: createRegistryLookup(pool), dataKey, now, trigger: 'cron',
      });
    }
    const code = failed.length || rescreen?.status === 'failed_closed' ? 1 : (rescreen?.status === 'flagged' ? 2 : 0);
    log(JSON.stringify({ status: code === 0 ? 'ok' : (code === 2 ? 'flagged' : 'failed'), datasets: sync.results, rescreen }));
    return { code, sync, rescreen };
  } catch (error) {
    const message = /^[A-Za-z0-9_ :.,()/-]{1,200}$/.test(error?.message || '') ? error.message : 'registry_sync_failed';
    log(JSON.stringify({ status: 'error', error: message }));
    return { code: 1 };
  } finally {
    if (pool && !injectedPool) await pool.end();
  }
}

if (require.main === module) {
  main().then(({ code }) => { process.exitCode = code; });
}

module.exports = { main, parseArgs };
