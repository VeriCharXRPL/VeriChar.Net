'use strict';

/**
 * Release condition pool tool for the release key holders (Testnet). Run it on a release
 * key holder's own machine, never on the VeriChar server.
 *
 *   npm run custody:conditions -- generate --count 50 --out ./release-batch-2026-12
 *   CUSTODY_API_TOKEN=... VERICHAR_API_URL=https://... npm run custody:conditions -- upload ./release-batch-2026-12
 *
 * generate: creates N PREIMAGE-SHA-256 condition/fulfillment pairs. Each fulfillment is
 * sealed at once in a version 2 envelope (AES-256-GCM, bound to its condition) and the
 * sealing key is split 2-of-2 between the two custodians. Nothing secret is printed.
 *   <out>/conditions.json          public: { batchId, conditions } (the upload body)
 *   <out>/envelopes/<cond>.json    sealed fulfillments (useless without both key shares)
 *   <out>/custodian-1/<cond>.json  key share 1 (give to custodian 1, then delete here)
 *   <out>/custodian-2/<cond>.json  key share 2 (give to custodian 2, then delete here)
 * Files are written with mode 600 in directories with mode 700, and <out> must not exist.
 *
 * upload: sends only conditions.json (public conditions) to the API with a bearer token
 * that has the custody:conditions scope. The token is read from the environment and is
 * never printed.
 *
 * To release a gift later, the escrow:release tool takes the gift's envelope and both
 * custodians' shares (ESCROW_ENVELOPE_FILE, ESCROW_KEY_SHARE_FILES).
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { generateConditionPair } = require('./condition');
const { sealAndSplitConditionForCustodians } = require('./fulfillmentCustody');
const { validateConditionUpload, MAX_UPLOAD_CONDITIONS } = require('./donorGifts');

const writeSecretJson = (file, value) => fs.writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600, flag: 'wx' });

/**
 * @returns {{ batchId: string, count: number, out: string }}
 */
function generateBatch({ count, out, batchId = `batch-${new Date().toISOString().slice(0, 10)}-${crypto.randomBytes(3).toString('hex')}` }) {
  if (!Number.isInteger(count) || count < 1 || count > MAX_UPLOAD_CONDITIONS) throw new Error(`count must be 1-${MAX_UPLOAD_CONDITIONS}`);
  if (!out) throw new Error('pass --out <new directory>');
  if (fs.existsSync(out)) throw new Error('the output directory already exists; choose a new one');
  for (const dir of ['', 'envelopes', 'custodian-1', 'custodian-2']) fs.mkdirSync(path.join(out, dir), { recursive: true, mode: 0o700 });
  const conditions = [];
  for (let i = 0; i < count; i += 1) {
    const pair = generateConditionPair();
    const { envelope, keyShares } = sealAndSplitConditionForCustodians({ fulfillmentHex: pair.fulfillment, condition: pair.condition });
    writeSecretJson(path.join(out, 'envelopes', `${pair.condition}.json`), envelope);
    writeSecretJson(path.join(out, 'custodian-1', `${pair.condition}.json`), keyShares[0]);
    writeSecretJson(path.join(out, 'custodian-2', `${pair.condition}.json`), keyShares[1]);
    conditions.push(pair.condition);
  }
  const body = { batchId, conditions };
  if (validateConditionUpload(body).error) throw new Error('generated batch failed validation');
  fs.writeFileSync(path.join(out, 'conditions.json'), `${JSON.stringify(body, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
  return { batchId, count, out };
}

async function uploadBatch({ dir, apiUrl, token, fetchImpl = fetch }) {
  if (!token) throw new Error('set CUSTODY_API_TOKEN (a token with the custody:conditions scope)');
  if (!apiUrl) throw new Error('set VERICHAR_API_URL');
  const url = new URL('/v1/custody/conditions', apiUrl);
  if (url.protocol !== 'https:' && !['127.0.0.1', 'localhost'].includes(url.hostname)) throw new Error('VERICHAR_API_URL must use https');
  const body = JSON.parse(fs.readFileSync(path.join(dir, 'conditions.json'), 'utf8'));
  const checked = validateConditionUpload(body);
  if (checked.error) throw new Error(`conditions.json is not valid: ${checked.error}`);
  const response = await fetchImpl(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
    body: JSON.stringify({ batchId: checked.batchId, conditions: checked.conditions }),
  });
  const result = await response.json().catch(() => ({}));
  if (response.status !== 201) throw new Error(`upload refused (${response.status} ${result.error || ''})`.trim());
  return { added: result.added, duplicates: result.duplicates, pool: result.pool };
}

function parseArgs(argv) {
  const [command, ...rest] = argv;
  const opts = { command, positional: [] };
  for (let i = 0; i < rest.length; i += 1) {
    if (rest[i] === '--count') opts.count = Number(rest[++i]);
    else if (rest[i] === '--out') opts.out = rest[++i];
    else if (rest[i] === '--batch-id') opts.batchId = rest[++i];
    else opts.positional.push(rest[i]);
  }
  return opts;
}

if (require.main === module) {
  (async () => {
    const opts = parseArgs(process.argv.slice(2));
    if (opts.command === 'generate') {
      const r = generateBatch({ count: opts.count, out: opts.out, ...(opts.batchId ? { batchId: opts.batchId } : {}) });
      process.stdout.write([
        `Generated ${r.count} release conditions (batch ${r.batchId}) in ${r.out}.`,
        'Next: give custodian-1/ to the first custodian and custodian-2/ to the second, then delete those folders here.',
        'Keep envelopes/ safe (it is useless without both shares). Upload conditions.json with: npm run custody:conditions -- upload <dir>',
        '',
      ].join('\n'));
    } else if (opts.command === 'upload') {
      const r = await uploadBatch({ dir: opts.positional[0], apiUrl: process.env.VERICHAR_API_URL, token: process.env.CUSTODY_API_TOKEN });
      process.stdout.write(`Uploaded: ${r.added} added, ${r.duplicates} already in the pool. Pool: ${r.pool.available} available of ${r.pool.total}.\n`);
    } else {
      throw new Error('usage: custody:conditions -- generate --count N --out DIR | upload DIR');
    }
  })().catch((error) => {
    process.stderr.write(`${error.message}\n`);
    process.exit(1);
  });
}

module.exports = { generateBatch, uploadBatch, parseArgs };
