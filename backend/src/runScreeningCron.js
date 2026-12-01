'use strict';

/**
 * CLI for the scheduled screening runner (npm run screening:run). Report-only by design:
 * it prints or writes a JSON report and never signs, submits, or reads a seed.
 *
 *   node src/runScreeningCron.js --manifest screening/manifest.json [--out report.json] [--read-ledger]
 *
 * Manifest (paths are relative to the manifest file; nothing personal is ever printed):
 *   {
 *     "issuer": "r...",                       credential issuer (multi-signed account)
 *     "sweepSubmitter": "r...",               optional: any account that will submit EscrowCancel
 *     "datasets": {
 *       "eoBmf": "eo_bmf.json",               { "checksums": {region: sha256}, "records": { "<ein>": { "ein", "subsectionCode" } } }
 *       "pub78": "data-download-pub78.txt",  "autoRevocation": "data-download-revocation.txt",
 *       "ofacSdn": "SDN.CSV", "ofacAlt": "ALT.CSV", "ofacSdnComments": "SDN_COMMENTS.CSV",
 *       "samExclusions": "SAM_Exclusions_Public_Extract.csv"
 *     },
 *     "charities": [...], "vendors": [...], "donorWallets": [...], "escrowOwners": ["r..."]
 *   }
 *
 * --read-ledger reads each credential (credentialLifecycle.readCredentialOnLedger) and each
 * escrow owner's expired escrows (escrowAutoCancel.findExpiredEscrows) from XRPL Testnet.
 * Read-only: config.js refuses any non-Testnet XRPL_WS_URL.
 *
 * --sync-ofac (or OFAC_SDN_SYNC_URL set) downloads SDN.CSV, ALT.CSV, and SDN_COMMENTS.CSV
 * from the official U.S. Treasury OFAC Sanctions List Service (ofacDatasetSync.js) right
 * before screening, replacing the manifest's OFAC files for this run. OFAC_SDN_SYNC_URL may
 * point at another official Treasury exports directory (https, Treasury / OFAC hosts only).
 * Each file's source URL, fetch time, SHA-256, and XRP-address count are added to the report
 * as `ofacSync`. Any download, HTTP, or format failure fails the run closed (exit 1).
 *   node src/runScreeningCron.js --manifest screening/manifest.json --sync-ofac --read-ledger
 *
 * Exit codes for a Render Cron Job: 0 clean, 2 flagged for review, 1 failed closed or error.
 */

const fs = require('node:fs');
const path = require('node:path');
const { runScheduledScreening, exitCodeFor } = require('./scheduledScreening');
const { syncOfacLegacyDatasets } = require('./ofacDatasetSync');

const RAW_DATASETS = ['pub78', 'autoRevocation', 'ofacSdn', 'ofacAlt', 'ofacSdnComments', 'samExclusions'];

function parseArgs(argv) {
  const args = { readLedger: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--read-ledger') args.readLedger = true;
    else if (arg === '--sync-ofac') args.syncOfac = true;
    else if (arg === '--manifest' || arg === '--out' || arg === '--code-hash') {
      const value = argv[i + 1];
      if (!value || value.startsWith('--')) throw new Error(`${arg} needs a value`);
      args[{ '--manifest': 'manifest', '--out': 'out', '--code-hash': 'codeHash' }[arg]] = value;
      i += 1;
    } else {
      throw new Error(`unknown argument ${arg}`);
    }
  }
  return args;
}

/** Read the manifest and every dataset file. A missing file stays missing (fail-closed). */
function loadManifest(manifestPath, { readFile = fs.readFileSync } = {}) {
  const manifest = JSON.parse(readFile(manifestPath, 'utf8'));
  const dir = path.dirname(manifestPath);
  const files = manifest.datasets || {};
  const datasets = {};
  const read = (name, asJson) => {
    if (typeof files[name] !== 'string') return;
    try {
      const raw = readFile(path.resolve(dir, files[name]));
      datasets[name] = asJson ? JSON.parse(raw.toString('utf8')) : raw;
    } catch {
      // Unreadable file: leave it out so the runner reports dataset_missing and fails closed.
    }
  };
  read('eoBmf', true);
  for (const name of RAW_DATASETS) read(name, false);
  return { manifest, datasets };
}

async function readLedgerState(manifest, { connect, readCredential, findExpired }) {
  const client = await connect();
  try {
    const withState = async (entries, subjectField) => {
      const out = [];
      for (const entry of entries || []) {
        let credential;
        try {
          const state = await readCredential(client, { issuer: manifest.issuer, subject: entry[subjectField] });
          credential = { exists: state.exists, expired: state.expired };
        } catch {
          credential = undefined; // unknown: the runner assumes it exists (fail-closed)
        }
        out.push({ ...entry, credential });
      }
      return out;
    };
    const charities = await withState(manifest.charities, 'xrplAddress');
    const vendors = await withState(manifest.vendors, 'payoutAddress');
    const expiredEscrows = [];
    for (const owner of manifest.escrowOwners || []) {
      const found = await findExpired(client, owner);
      expiredEscrows.push(...found.expired);
    }
    return { charities, vendors, expiredEscrows };
  } finally {
    if (client.isConnected()) await client.disconnect();
  }
}

/**
 * @returns {Promise<{ code: number, report: object|null, error?: string }>}
 */
async function main(argv = process.argv.slice(2), {
  env = process.env,
  now = Date.now,
  log = (line) => process.stdout.write(`${line}\n`),
  writeFile = fs.writeFileSync,
  readFile = fs.readFileSync,
  ledger,
  fetchImpl = globalThis.fetch,
} = {}) {
  try {
    const args = parseArgs(argv);
    const manifestPath = args.manifest || env.SCREENING_MANIFEST;
    if (!manifestPath) throw new Error('--manifest (or SCREENING_MANIFEST) is required');
    const codeHash = args.codeHash || env.RENDER_GIT_COMMIT;
    const { manifest, datasets } = loadManifest(manifestPath, { readFile });
    const syncUrl = typeof env.OFAC_SDN_SYNC_URL === 'string' ? env.OFAC_SDN_SYNC_URL.trim() : '';
    let ofacSync = null;
    if (args.syncOfac || syncUrl) {
      // Fail closed: any OFAC download or format problem throws and the run exits 1.
      const synced = await syncOfacLegacyDatasets({ fetchImpl, baseUrl: syncUrl || undefined, now });
      Object.assign(datasets, synced.datasets);
      ofacSync = synced.sync;
    }
    let { charities, vendors } = manifest;
    let expiredEscrows = [];
    if (args.readLedger) {
      const deps = ledger || {
        connect: require('./client').connectClient,
        readCredential: require('./credentialLifecycle').readCredentialOnLedger,
        findExpired: require('./escrowAutoCancel').findExpiredEscrows,
      };
      ({ charities, vendors, expiredEscrows } = await readLedgerState(manifest, deps));
    }
    const report = runScheduledScreening({
      issuer: manifest.issuer,
      codeHash,
      nowMs: now(),
      datasets,
      charities,
      vendors,
      donorWallets: manifest.donorWallets,
      expiredEscrows,
      sweepSubmitter: manifest.sweepSubmitter,
    });
    // Provenance of the downloaded OFAC files (the screening body and reportHash are unchanged).
    if (ofacSync) report.ofacSync = ofacSync;
    const serialized = JSON.stringify(report, null, 2);
    if (args.out) writeFile(args.out, `${serialized}\n`);
    log(JSON.stringify({
      policy: report.policy,
      status: report.status,
      runAt: report.runAt,
      reportHash: report.reportHash,
      datasetProblems: report.datasetProblems,
      counts: report.counts,
      ofacSync: ofacSync ? {
        xrpAddressCount: ofacSync.xrpAddressCount,
        sha256: Object.fromEntries(Object.entries(ofacSync.files).map(([k, v]) => [k, v.sha256])),
      } : null,
      out: args.out || null,
    }));
    if (!args.out) log(serialized);
    return { code: exitCodeFor(report), report };
  } catch (error) {
    log(JSON.stringify({ status: 'error', error: error.message }));
    return { code: 1, report: null, error: error.message };
  }
}

if (require.main === module) {
  main().then(({ code }) => { process.exitCode = code; });
}

module.exports = { main, parseArgs, loadManifest };
