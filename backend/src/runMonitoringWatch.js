'use strict';

/**
 * CLI for the escrow-expiry watchdog and oracle-liveness / signer-list drift monitor.
 * Read-only by design: it reads XRPL Testnet (config.js refuses any other network),
 * prints one secret-free alert payload (monitoring.buildAlertPayload), and exits.
 * It never signs, submits, or reads a seed. Run it as a Render Cron Job so a non-zero
 * exit raises Render's failed-job notification, or pipe stdout to an alert router.
 *
 *   node src/runMonitoringWatch.js --config monitoring/watch.json [--code-hash <sha>]
 *
 * Config (public XRPL addresses only; nothing personal):
 *   {
 *     "escrowOwners": ["r..."],                    donor/escrow owner accounts to watch
 *     "warnWithinSeconds": 86400, "criticalWithinSeconds": 3600,
 *     "oracleAccounts": [
 *       { "account": "r...", "expectedQuorum": 2, "expectedSigners": ["r...", "r..."] }
 *     ]
 *   }
 * MONITORING_WATCH_CONFIG may be used instead of --config (a path).
 *
 * Exit codes: 0 ok, 2 warning, 3 critical, 1 error (fails closed: an unreadable config or
 * an XRPL read failure is an error, never a silent pass).
 */

const fs = require('node:fs');
const {
  buildAlertPayload,
  evaluateEscrowExpiries,
  evaluateOracleAccountHealth,
  fetchOracleAccountState,
  fetchOwnedEscrows,
} = require('./monitoring');

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--config' || arg === '--code-hash') {
      const value = argv[i + 1];
      if (!value || value.startsWith('--')) throw new Error(`${arg} needs a value`);
      args[arg === '--config' ? 'config' : 'codeHash'] = value;
      i += 1;
    } else {
      throw new Error(`unknown argument ${arg}`);
    }
  }
  return args;
}

const EXIT_CODES = Object.freeze({ ok: 0, warning: 2, critical: 3 });

async function main(argv = process.argv.slice(2), {
  env = process.env,
  now = Date.now,
  log = (line) => process.stdout.write(`${line}\n`),
  readFile = fs.readFileSync,
  connect = () => require('./client').connectClient(),
} = {}) {
  let client;
  try {
    const args = parseArgs(argv);
    const configPath = args.config || env.MONITORING_WATCH_CONFIG;
    if (!configPath) throw new Error('--config (or MONITORING_WATCH_CONFIG) is required');
    const config = JSON.parse(readFile(configPath, 'utf8'));
    const owners = Array.isArray(config.escrowOwners) ? config.escrowOwners : [];
    const oracles = Array.isArray(config.oracleAccounts) ? config.oracleAccounts : [];
    if (owners.length === 0 && oracles.length === 0) throw new Error('config watches nothing');

    client = await connect();
    const escrows = [];
    for (const owner of owners) escrows.push(...await fetchOwnedEscrows(client, owner));
    const escrowExpiry = evaluateEscrowExpiries(escrows, {
      nowUnixSeconds: Math.floor(now() / 1000),
      ...(Number.isSafeInteger(config.warnWithinSeconds) ? { warnWithinSeconds: config.warnWithinSeconds } : {}),
      ...(Number.isSafeInteger(config.criticalWithinSeconds) ? { criticalWithinSeconds: config.criticalWithinSeconds } : {}),
    });
    const oracleHealth = [];
    for (const o of oracles) {
      const state = await fetchOracleAccountState(client, o.account);
      oracleHealth.push(evaluateOracleAccountHealth({
        accountInfo: state.accountInfo,
        signerLists: state.signerLists,
        expectedSigners: o.expectedSigners,
        expectedQuorum: o.expectedQuorum,
      }));
    }
    const payload = buildAlertPayload({
      escrowExpiry,
      oracleHealth,
      nowMs: now(),
      codeHash: args.codeHash || env.RENDER_GIT_COMMIT,
    });
    log(JSON.stringify(payload));
    return { code: EXIT_CODES[payload.severity], payload };
  } catch (error) {
    log(JSON.stringify({ policy: 'verichar/monitoring-alert/v1', severity: 'critical', status: 'error', error: error.message }));
    return { code: 1, payload: null, error: error.message };
  } finally {
    try {
      if (client?.isConnected?.()) await client.disconnect();
    } catch {
      // Closing failed; the result already stands.
    }
  }
}

if (require.main === module) {
  main().then(({ code }) => { process.exitCode = code; });
}

module.exports = { main, parseArgs, EXIT_CODES };
