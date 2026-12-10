'use strict';

/**
 * Oracle tool (Testnet): run on an independent oracle's OWN machine, never on VeriChar's.
 *
 *   npm run oracle:keys -- keygen --out ./oracle-a-keys
 *   npm run oracle:keys -- open-share --key ./oracle-a-keys/private-key.jwk.json --oracle-id oracle-a \
 *     --kit release-kit.json --release release-package.json --out ./oracle-a-share.json
 *
 * keygen: makes the oracle's P-256 key pair. private-key.jwk.json (mode 600) never leaves
 * this machine. public-key.json is what the oracle gives VeriChar for
 * ORACLE_PUBLIC_KEYS_JSON. Prints only the public key and its fingerprint.
 *
 * open-share: after the oracle has satisfied itself that the item was delivered, it opens
 * ITS OWN key share of one gift's release kit (the kit is public:
 * GET /v1/custody/release-kits/<condition>). Before opening, it checks that the kit, the
 * release package, and the escrow on the validated Testnet ledger all describe the same gift
 * (condition, need, vendor, gift tag, amount) and that the refund window has not opened.
 * Writes the opened share (mode 600) and prints nothing secret. One share alone reveals
 * nothing; the escrow:release tool needs both oracles' shares.
 *
 * What this tool does not do: decide whether delivery happened. The automatic invoice and
 * delivery checks in oracle.js are still a stub that refuses every release. Until they are
 * built, each oracle confirms delivery by its own process before running open-share.
 */

const fs = require('node:fs');
const path = require('node:path');
const kitLib = require('./releaseKit');
const { checkPackage, giftTermsFromPackage } = require('./releaseEscrow');

const writeSecretJson = (file, value) => fs.writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600, flag: 'wx' });

async function keygen({ out }) {
  if (!out) throw new Error('pass --out <new directory>');
  if (fs.existsSync(out)) throw new Error('the output directory already exists; choose a new one');
  fs.mkdirSync(out, { recursive: true, mode: 0o700 });
  const pair = await kitLib.generateOracleKeyPair();
  writeSecretJson(path.join(out, 'private-key.jwk.json'), pair.privateKeyJwk);
  fs.writeFileSync(path.join(out, 'public-key.json'), `${JSON.stringify({ publicKeyJwk: pair.publicKeyJwk, keyId: pair.keyId }, null, 2)}\n`, { mode: 0o644, flag: 'wx' });
  return { publicKeyJwk: pair.publicKeyJwk, keyId: pair.keyId, out };
}

/** Check that the kit and the release package describe the same gift. Public data only. */
function checkKitAgainstPackage(kit, releasePackage) {
  const tx = checkPackage(releasePackage);
  if (!kit || !kit.sealedEnvelope || !Array.isArray(kit.oracleShares)) throw new Error('not a release kit');
  if (kit.condition !== tx.Condition) throw new Error('the release kit is for a different escrow');
  const terms = giftTermsFromPackage(releasePackage);
  if (terms.amountDrops === undefined) throw new Error('the release package does not name the amount; ask for a new one');
  const expected = kitLib.donorGiftBinding({ condition: tx.Condition, ...terms });
  for (const [k, v] of Object.entries(expected)) {
    if (kit.sealedEnvelope[k] !== v) throw new Error(`the release kit does not match the release package (${k})`);
  }
  return { tx, terms };
}

/** The escrow on the validated ledger must still match the gift, before the refund window. */
async function checkLedger(client, tx, terms) {
  let entry;
  try {
    entry = await client.request({ command: 'ledger_entry', escrow: { owner: tx.Owner, seq: tx.OfferSequence }, ledger_index: 'validated' });
  } catch (error) {
    if (error?.data?.error === 'entryNotFound') throw new Error('the escrow is no longer on the ledger (already finished or refunded)');
    throw error;
  }
  const node = entry.result.node;
  const same = node.Condition === tx.Condition && node.Destination === terms.destination
    && node.DestinationTag === terms.destinationTag && String(node.Amount) === String(terms.amountDrops);
  if (!same) throw new Error('the escrow on the ledger does not match the release package');
  const ledger = await client.request({ command: 'ledger', ledger_index: 'validated' });
  if (Number.isInteger(node.CancelAfter) && ledger.result.ledger.close_time >= node.CancelAfter) {
    throw new Error('the refund window is open; this gift can only go back to the donor now');
  }
}

async function openShare({ keyFile, oracleId, kit, releasePackage, out, client }) {
  if (!out) throw new Error('pass --out <new file>');
  if (fs.existsSync(out)) throw new Error('the output file already exists');
  const { tx, terms } = checkKitAgainstPackage(kit, releasePackage);
  if (client) await checkLedger(client, tx, terms);
  const privateKeyJwk = JSON.parse(fs.readFileSync(keyFile, 'utf8'));
  const mine = kit.oracleShares.find((s) => s && s.oracleId === oracleId);
  if (!mine) throw new Error('this release kit has no share for that oracle id');
  const share = await kitLib.openOracleShare(mine, privateKeyJwk, { oracleId, condition: tx.Condition });
  writeSecretJson(out, share);
  return { out, condition: tx.Condition };
}

function parseArgs(argv) {
  const [command, ...rest] = argv;
  const opts = { command };
  const names = { '--out': 'out', '--key': 'key', '--oracle-id': 'oracleId', '--kit': 'kit', '--release': 'release' };
  for (let i = 0; i < rest.length; i += 1) {
    if (!names[rest[i]]) throw new Error(`unknown option ${rest[i]}`);
    opts[names[rest[i]]] = rest[++i];
  }
  return opts;
}

if (require.main === module) {
  (async () => {
    const opts = parseArgs(process.argv.slice(2));
    if (opts.command === 'keygen') {
      const r = await keygen({ out: opts.out });
      process.stdout.write([
        `Made an oracle key pair in ${r.out}.`,
        'private-key.jwk.json stays on this machine. Never send it to anyone, VeriChar included.',
        'Give VeriChar this public key (also in public-key.json):',
        JSON.stringify(r.publicKeyJwk),
        `Fingerprint (keyId): ${r.keyId}`,
        '',
      ].join('\n'));
    } else if (opts.command === 'open-share') {
      for (const k of ['key', 'oracleId', 'kit', 'release', 'out']) if (!opts[k]) throw new Error(`missing --${k === 'oracleId' ? 'oracle-id' : k}`);
      const kit = JSON.parse(fs.readFileSync(opts.kit, 'utf8'));
      const releasePackage = JSON.parse(fs.readFileSync(opts.release, 'utf8'));
      const { connectClient } = require('./client'); // refuses any non-Testnet endpoint
      const client = await connectClient();
      try {
        const r = await openShare({ keyFile: opts.key, oracleId: opts.oracleId, kit, releasePackage, out: opts.out, client });
        process.stdout.write(`Opened this oracle's share for condition ${r.condition.slice(0, 16)}… into ${r.out} (mode 600).\nGive it only to the person submitting the release, together with the other oracle's share.\n`);
      } finally {
        await client.disconnect();
      }
    } else {
      throw new Error('usage: oracle:keys -- keygen --out DIR | open-share --key FILE --oracle-id ID --kit FILE --release FILE --out FILE');
    }
  })().catch((error) => {
    process.stderr.write(`${error.message}\n`);
    process.exit(1);
  });
}

module.exports = { keygen, openShare, checkKitAgainstPackage, checkLedger, parseArgs };
