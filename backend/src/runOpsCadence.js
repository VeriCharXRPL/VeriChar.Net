'use strict';

/**
 * Single-shot operational cadence (npm run ops:cadence).
 *
 * Report-only and fail-closed: refreshes and verifies the official U.S. Treasury
 * OFAC SDN dataset, probes live production health, and optionally runs the
 * escrow-expiry / oracle-liveness watchdog. Prints one structured JSON summary
 * and exits non-zero on failure. Never signs, submits, or reads a seed.
 *
 *   node src/runOpsCadence.js
 *   node src/runOpsCadence.js --status-url https://api.verichar.net/v1/monitoring/status
 *   node src/runOpsCadence.js --watch-config monitoring/watch.json
 *   node src/runOpsCadence.js --sync-ofac-legacy
 *   node src/runOpsCadence.js --skip-ofac --skip-status --watch-config watch.json
 *
 * Environment:
 *   OFAC_SDN_URL              official Treasury file URL (default: SDN_ADVANCED.XML)
 *   OFAC_SDN_SYNC_URL         official Treasury exports directory (legacy CSVs)
 *   MONITORING_STATUS_URL     default https://api.verichar.net/v1/monitoring/status
 *   MONITORING_WATCH_CONFIG   path to watch config (same as npm run monitor:watch)
 *   RENDER_GIT_COMMIT         recorded as code_version
 *
 * Exit codes (suitable for a Render Cron Job or a daily routine):
 *   0 ok, 2 warning (status degraded or watch warning), 3 critical (watch),
 *   1 error / fail-closed (OFAC, network, or unreadable config).
 */

const {
  fetchOfacSdnXrpDataset,
  syncOfacLegacyDatasets,
  OFAC_EXPORTS_BASE_URL,
} = require('./ofacDatasetSync');
const { assertNoSecretKeys } = require('./auditMemo');
const watch = require('./runMonitoringWatch');

const POLICY = 'verichar/ops-cadence/v1';
const DEFAULT_STATUS_URL = 'https://api.verichar.net/v1/monitoring/status';
const DEFAULT_STATUS_HOST = 'api.verichar.net';
const DEFAULT_STATUS_PATH = '/v1/monitoring/status';
const DEFAULT_STATUS_TIMEOUT_MS = 15_000;
const EXIT_CODES = Object.freeze({ ok: 0, warning: 2, critical: 3, error: 1 });

function parseArgs(argv) {
  const args = { syncOfac: true, probeStatus: true, syncOfacLegacy: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--skip-ofac') args.syncOfac = false;
    else if (arg === '--skip-status') args.probeStatus = false;
    else if (arg === '--sync-ofac-legacy') args.syncOfacLegacy = true;
    else if (arg === '--status-url' || arg === '--watch-config' || arg === '--code-hash' || arg === '--ofac-url') {
      const value = argv[i + 1];
      if (!value || value.startsWith('--')) throw new Error(`${arg} needs a value`);
      const key = {
        '--status-url': 'statusUrl',
        '--watch-config': 'watchConfig',
        '--code-hash': 'codeHash',
        '--ofac-url': 'ofacUrl',
      }[arg];
      args[key] = value;
      i += 1;
    } else {
      throw new Error(`unknown argument ${arg}`);
    }
  }
  return args;
}

/** https on api.verichar.net only; http/https localhost is allowed for tests. */
function assertStatusUrl(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error('status URL is not a valid URL');
  }
  if (parsed.username || parsed.password) throw new Error('status URL must not include credentials');
  const local = parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost';
  if (local) {
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error('localhost status URL must use http or https');
    }
    return parsed.toString();
  }
  if (parsed.protocol !== 'https:' || parsed.hostname !== DEFAULT_STATUS_HOST || parsed.pathname !== DEFAULT_STATUS_PATH) {
    throw new Error(`status URL must be https://${DEFAULT_STATUS_HOST}${DEFAULT_STATUS_PATH}`);
  }
  return parsed.toString();
}

function ofacSummary(result) {
  return {
    status: 'ok',
    sourceUrl: result.sourceUrl,
    fetchedAt: result.fetchedAt,
    format: result.format,
    sha256: result.sha256,
    bytes: result.bytes,
    entryCount: result.entryCount,
    labeledCount: result.labeledCount,
    labeledAddresses: (result.addresses || [])
      .filter((a) => a.labeled)
      .map((a) => ({ address: a.address, entityNumbers: [...(a.entityNumbers || [])] })),
  };
}

async function runOfac({ fetchImpl, url, now, timeoutMs }) {
  const result = await fetchOfacSdnXrpDataset({ fetchImpl, url, now, timeoutMs });
  return ofacSummary(result);
}

async function runOfacLegacy({ fetchImpl, baseUrl, now, timeoutMs }) {
  const synced = await syncOfacLegacyDatasets({ fetchImpl, baseUrl, now, timeoutMs });
  return {
    status: 'ok',
    source: synced.sync.source,
    baseUrl: synced.sync.baseUrl,
    files: synced.sync.files,
    xrpAddressCount: synced.sync.xrpAddressCount,
  };
}

async function probeStatus({ fetchImpl, url, timeoutMs }) {
  const sourceUrl = assertStatusUrl(url);
  if (typeof fetchImpl !== 'function') throw new Error('no fetch implementation');
  let response;
  try {
    response = await fetchImpl(sourceUrl, {
      method: 'GET',
      redirect: 'error',
      headers: { accept: 'application/json' },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    throw new Error(`status probe failed: ${error?.name === 'TimeoutError' ? 'timeout' : 'network error'}`);
  }
  let body;
  try {
    body = await response.json();
  } catch {
    throw new Error('status probe returned a non-JSON body');
  }
  assertNoSecretKeys(body, 'monitoring-status');
  const ok = response.status === 200 && body.status === 'ok';
  const degraded = body.status === 'degraded' || response.status === 503;
  return {
    status: ok ? 'ok' : (degraded ? 'degraded' : 'error'),
    sourceUrl,
    httpStatus: response.status,
    checked_at: typeof body.checked_at === 'string' ? body.checked_at : null,
    degraded_by: Array.isArray(body.degraded_by) ? body.degraded_by : [],
    checks: body.checks ?? null,
    guardrails: body.guardrails ?? null,
    warnings: Array.isArray(body.warnings) ? body.warnings : [],
    code_version: typeof body.code_version === 'string' ? body.code_version : null,
  };
}

function codeVersionOf(value) {
  return typeof value === 'string' && /^[a-fA-F0-9]{7,64}$/.test(value) ? value.slice(0, 7).toLowerCase() : null;
}

function exitAndSeverity(summary) {
  const ofacFailed = summary.ofac && summary.ofac.status === 'error';
  const legacyFailed = summary.ofac_legacy && summary.ofac_legacy.status === 'error';
  const probeFailed = summary.status_probe && summary.status_probe.status === 'error';
  const watchFailed = summary.watch && summary.watch.status === 'error';
  if (summary.error || ofacFailed || legacyFailed || probeFailed || watchFailed) {
    return { severity: 'error', code: EXIT_CODES.error };
  }
  const watchSeverity = summary.watch && summary.watch.status !== 'skipped' ? summary.watch.severity : 'ok';
  if (watchSeverity === 'critical') return { severity: 'critical', code: EXIT_CODES.critical };
  if (watchSeverity === 'warning' || (summary.status_probe && summary.status_probe.status === 'degraded')) {
    return { severity: 'warning', code: EXIT_CODES.warning };
  }
  return { severity: 'ok', code: EXIT_CODES.ok };
}

/**
 * @returns {Promise<{ code: number, summary: object }>}
 */
async function main(argv = process.argv.slice(2), {
  env = process.env,
  now = Date.now,
  log = (line) => process.stdout.write(`${line}\n`),
  fetchImpl = globalThis.fetch,
  watchMain = watch.main,
  connect,
  readFile,
  statusTimeoutMs = DEFAULT_STATUS_TIMEOUT_MS,
} = {}) {
  const checkedAt = new Date(now()).toISOString();
  try {
    const args = parseArgs(argv);
    const watchConfig = args.watchConfig || (typeof env.MONITORING_WATCH_CONFIG === 'string' && env.MONITORING_WATCH_CONFIG.trim()) || null;
    if (!args.syncOfac && !args.syncOfacLegacy && !args.probeStatus && !watchConfig) {
      throw new Error('cadence runs nothing: provide OFAC, a status probe, or a watch config');
    }
    const ofacUrl = args.ofacUrl || (typeof env.OFAC_SDN_URL === 'string' && env.OFAC_SDN_URL.trim()) || `${OFAC_EXPORTS_BASE_URL}SDN_ADVANCED.XML`;
    const statusUrl = args.statusUrl || (typeof env.MONITORING_STATUS_URL === 'string' && env.MONITORING_STATUS_URL.trim()) || DEFAULT_STATUS_URL;
    const codeHash = args.codeHash || env.RENDER_GIT_COMMIT;

    const ofac = args.syncOfac
      ? await runOfac({ fetchImpl, url: ofacUrl, now }).catch((error) => ({ status: 'error', error: error.message }))
      : { status: 'skipped' };

    const ofacLegacy = args.syncOfacLegacy
      ? await runOfacLegacy({
        fetchImpl,
        baseUrl: (typeof env.OFAC_SDN_SYNC_URL === 'string' && env.OFAC_SDN_SYNC_URL.trim()) || undefined,
        now,
      }).catch((error) => ({ status: 'error', error: error.message }))
      : { status: 'skipped' };

    const statusProbe = args.probeStatus
      ? await probeStatus({ fetchImpl, url: statusUrl, timeoutMs: statusTimeoutMs }).catch((error) => ({
        status: 'error',
        error: error.message,
      }))
      : { status: 'skipped' };

    let watchResult = { status: 'skipped', reason: 'no_watch_config' };
    if (watchConfig) {
      const watchArgs = ['--config', watchConfig];
      if (args.codeHash) watchArgs.push('--code-hash', args.codeHash);
      const result = await watchMain(watchArgs, {
        env,
        now,
        log: () => {},
        connect,
        readFile,
      });
      if (result.code === 1 || !result.payload) {
        watchResult = { status: 'error', error: result.error || 'watch failed closed' };
      } else {
        watchResult = {
          status: 'ok',
          severity: result.payload.severity,
          exitCode: result.code,
          payload: result.payload,
        };
      }
    }

    const summary = {
      policy: POLICY,
      checked_at: checkedAt,
      code_version: codeVersionOf(codeHash),
      ofac,
      ofac_legacy: ofacLegacy,
      status_probe: statusProbe,
      watch: watchResult,
    };
    const { severity, code } = exitAndSeverity(summary);
    summary.severity = severity;
    assertNoSecretKeys(summary, 'ops-cadence');
    log(JSON.stringify(summary));
    return { code, summary };
  } catch (error) {
    const summary = {
      policy: POLICY,
      severity: 'error',
      checked_at: checkedAt,
      error: error.message,
    };
    log(JSON.stringify(summary));
    return { code: EXIT_CODES.error, summary };
  }
}

if (require.main === module) {
  main().then(({ code }) => { process.exitCode = code; });
}

module.exports = {
  POLICY,
  DEFAULT_STATUS_URL,
  EXIT_CODES,
  parseArgs,
  assertStatusUrl,
  main,
};
