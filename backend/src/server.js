'use strict';

const { createApiServer } = require('./api');
const { runMigrations } = require('./migrate');
const { createRateLimiter, isRateLimitDisabled } = require('./securityHeaders');
const { resolveNetwork } = require('./config');
// Loading these modules validates their feature switches before migrations or listening.
require('./credentialsPolicy');
require('./tokenEscrow');
const { evaluateMainnetReadiness } = require('./mainnetReadiness');
const { mainnetBootEnvProblems } = require('./compliance');

/**
 * M2 (December 2026 hardening): defense in depth on top of config.js (which already refuses
 * NETWORK=mainnet without MAINNET_ENABLED=true). When the resolved network is Mainnet, the
 * server refuses to start unless evaluateMainnetReadiness() reports ready_for_mainnet (every
 * legal, audit, oracle and founder gate signed off), account security (passcode + 2FA) is not
 * switched off, and rate limiting is on. Fail closed: any error evaluating readiness stops boot.
 *
 * Wave 5: Goods Mainnet readiness is the 24 core gates (care-voucher counsel gates are tracked
 * separately and never block ordinary goods gifts; CLOSED.careVouchers stays false and the care
 * routes answer 403 compliance_closed on Mainnet regardless). Mainnet also refuses to boot unless
 * compliance.js mainnetBootEnvProblems(env) finds nothing: a strong APPLICATION_DATA_KEY (the HKDF
 * root of the tracking keys), a Postgres DATABASE_URL, database TLS not disabled, TURNSTILE_SECRET_KEY
 * and CARRIER_WEBHOOK_SECRET. Only names and reasons are reported, never values.
 */
function assertMainnetStartAllowed({ env = process.env, evaluate = evaluateMainnetReadiness } = {}) {
  const network = resolveNetwork(env).name;
  if (network !== 'mainnet') return { network, ready: false, enforced: false };
  let report;
  try {
    report = evaluate();
  } catch (error) {
    throw new Error('SECURITY: NETWORK=mainnet but the Mainnet readiness check failed (' + error.message + '). Refusing to start.');
  }
  if (!report || report.ready_for_mainnet !== true) {
    const blockers = report && Array.isArray(report.blockers) ? report.blockers.join(', ') : 'unknown';
    throw new Error('SECURITY: NETWORK=mainnet but Mainnet readiness gates are not signed off (blockers: ' + blockers + '). Refusing to start.');
  }
  const envProblems = mainnetBootEnvProblems(env);
  if (envProblems.length > 0) {
    throw new Error('SECURITY: NETWORK=mainnet needs a complete, safe production environment (' + envProblems.join('; ') + '). Refusing to start.');
  }
  if (env.ACCOUNT_SECURITY_ENFORCED === 'false') {
    throw new Error('SECURITY: NETWORK=mainnet requires account passcode + 2FA (ACCOUNT_SECURITY_ENFORCED must not be false). Refusing to start.');
  }
  if (isRateLimitDisabled(env)) {
    throw new Error('SECURITY: NETWORK=mainnet requires rate limiting (RATE_LIMIT_DISABLED must not be true). Refusing to start.');
  }
  return { network, ready: true, enforced: true };
}

/** Optionally rewrite legacy private data, then log the number of legacy values that remain. */
async function privateDataAtBoot(databaseUrl, env, log) {
  const { Pool } = require('pg');
  const appData = require('./applicationData');
  const reseal = env.RESEAL_AT_BOOT === 'true' && Boolean(env.APPLICATION_DATA_KEY);
  let key, previousKey;
  if (reseal) {
    key = appData.getApplicationDataKey(env.APPLICATION_DATA_KEY);
    previousKey = appData.getPreviousApplicationDataKey(env.APPLICATION_DATA_KEY_PREVIOUS || '', key);
  }
  const pool = new Pool({
    connectionString: databaseUrl,
    ssl: env.DATABASE_SSL === 'false' ? false : { rejectUnauthorized: true },
    max: 1,
    connectionTimeoutMillis: 10000,
  });
  try {
    const sweeper = require('./resealPrivateData');
    if (reseal) {
      for (let attempt = 1; ; attempt += 1) {
        try {
          await sweeper.resealLegacyPrivateData(pool, { key, previousKey, log });
          break;
        } catch (error) {
          if (attempt >= 3) throw error;
          await new Promise((resolve) => setTimeout(resolve, attempt * 500));
        }
      }
    }
    try {
      const counts = await sweeper.countLegacyPrivateData(pool);
      const parts = Object.entries(counts).map(([table, count]) => table + '=' + Number(count));
      const total = Object.values(counts).reduce((sum, count) => sum + Number(count), 0);
      log('Legacy private data remaining: ' + total + ' (' + parts.join(', ') + ').');
    } catch (error) {
      const code = error && error.code != null ? String(error.code) : 'unknown';
      console.error('Legacy private data count failed: ' + code);
    }
  } finally {
    await pool.end();
  }
}

/**
 * Boot: when DATABASE_URL is set, apply the idempotent SQL migrations first, then listen.
 * Without DATABASE_URL (local dev, tests) nothing touches a database and the server
 * starts exactly as before. A failed migration stops boot (fail closed), so a broken
 * schema is never served; on Render the previous deploy keeps running.
 */
async function start({
  env = process.env,
  migrate = runMigrations,
  createServer = createApiServer,
  log = console.log,
  evaluateReadiness = evaluateMainnetReadiness,
  purgeConfidentiality = null,
  processPrivateData = privateDataAtBoot,
} = {}) {
  // M2: fail closed before anything else (no migration, no listener) on an unready Mainnet.
  const { network } = assertMainnetStartAllowed({ env, evaluate: evaluateReadiness });
  const port = Number(env.PORT || 3000);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('PORT must be an integer between 1 and 65535.');
  }

  const databaseUrl = typeof env.DATABASE_URL === 'string' ? env.DATABASE_URL.trim() : '';
  if (databaseUrl) {
    await migrate({ connectionString: databaseUrl });
    log('Database migrations are up to date.');
  } else {
    log('DATABASE_URL is not set; skipping database migrations.');
  }
  if (databaseUrl) {
    await processPrivateData(databaseUrl, env, log);
  }

  // Security headers are always on; the per-IP rate limiter is on unless RATE_LIMIT_DISABLED=true.
  const limiter = createRateLimiter({ env });
  log(limiter
    ? `Security headers on; rate limiting on (${limiter.generalLimit} requests and ${limiter.postLimit} POSTs per ${limiter.windowMs / 1000}s per client IP).`
    : 'Security headers on; rate limiting DISABLED (RATE_LIMIT_DISABLED=true).');
  const server = createServer({ rateLimiter: limiter });
  await new Promise((resolve) => server.listen(port, resolve));
  log(`VeriChar ${network === 'mainnet' ? 'Mainnet' : 'Testnet'} API listening on port ${port}.`);
  if (databaseUrl) {
    const { scheduleConfidentialityPurge, purgeExpiredConfidentiality } = require('./veriproDeletion');
    const purge = purgeConfidentiality || (async () => {
      const { Pool } = require('pg');
      const pool = new Pool({
        connectionString: databaseUrl,
        ssl: env.DATABASE_SSL === 'false' ? false : { rejectUnauthorized: true },
        max: 1,
      });
      try {
        return await purgeExpiredConfidentiality(pool);
      } finally {
        await pool.end();
      }
    });
    const timer = scheduleConfidentialityPurge(purge);
    server.once('close', () => clearInterval(timer));
  }
  return server;
}

if (require.main === module) {
  start().catch((error) => {
    console.error(`VeriChar API failed to start: ${error.message}`);
    process.exit(1);
  });
}

module.exports = { start, assertMainnetStartAllowed };
