'use strict';

const { createApiServer } = require('./api');
const { runMigrations } = require('./migrate');
const { createRateLimiter } = require('./securityHeaders');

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
} = {}) {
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

  // Security headers are always on; the per-IP rate limiter is on unless RATE_LIMIT_DISABLED=true.
  const limiter = createRateLimiter({ env });
  log(limiter
    ? `Security headers on; rate limiting on (${limiter.generalLimit} requests and ${limiter.postLimit} POSTs per ${limiter.windowMs / 1000}s per client IP).`
    : 'Security headers on; rate limiting DISABLED (RATE_LIMIT_DISABLED=true).');
  const server = createServer({ rateLimiter: limiter });
  await new Promise((resolve) => server.listen(port, resolve));
  log(`VeriChar Testnet API listening on port ${port}.`);
  return server;
}

if (require.main === module) {
  start().catch((error) => {
    console.error(`VeriChar API failed to start: ${error.message}`);
    process.exit(1);
  });
}

module.exports = { start };
