'use strict';

/**
 * Operator command for manual VeriPro deletion requests.
 *   node scripts/veriproMembers.js delete <member-id>                     (dry run)
 *   node scripts/veriproMembers.js delete <member-id> --confirm DELETE
 *   node scripts/veriproMembers.js find <wallet-address>
 * Add --production for production or any non-local database.
 */

const { normalizeConfidentialityAddress } = require('../src/proConfidentiality');

const USAGE = 'Usage: node scripts/veriproMembers.js delete <member-id> [--confirm DELETE] | find <wallet-address> [--production]';

function parse(input) {
  const args = input.filter((arg) => arg !== '--production');
  const production = args.length !== input.length;
  if (input.length - args.length > 1) throw new Error(USAGE);
  if (args[0] === 'delete' && (args.length === 2 || (args.length === 4 && args[2] === '--confirm' && args[3] === 'DELETE'))) {
    const id = args[1];
    if (typeof id !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(id)) {
      throw new Error('A valid VeriPro member id is required.');
    }
    return { command: 'delete', id, confirm: args.length === 4, production };
  }
  if (args.length === 2 && args[0] === 'find') {
    let address;
    try { address = normalizeConfidentialityAddress(args[1]); } catch {
      throw new Error('A valid XRPL wallet address is required.');
    }
    return { command: 'find', address, production };
  }
  throw new Error(USAGE);
}

function isProductionDatabase(connectionString, env = process.env) {
  let url;
  try {
    const emptyHost = /^(postgres(?:ql)?:\/\/(?:[^@/?#]*@)?)(?=[/?]|$)/i;
    url = new URL(connectionString.replace(emptyHost, '$1localhost'));
    if (emptyHost.test(connectionString) && !url.searchParams.has('host') && env.PGHOST) {
      url.searchParams.set('host', env.PGHOST);
    }
    if (!['postgres:', 'postgresql:'].includes(url.protocol)) throw new Error('invalid');
  } catch {
    throw new Error('DATABASE_URL must be a valid Postgres connection URL.');
  }
  const decode = (v) => decodeURIComponent(v || '').toLowerCase();
  let host, database;
  try {
    host = decode(url.searchParams.get('host') || url.searchParams.get('hostaddr') || url.hostname);
    database = decode(url.searchParams.get('dbname') || url.searchParams.get('database') || url.pathname.replace(/^\//, ''));
  } catch {
    throw new Error('DATABASE_URL must be a valid Postgres connection URL.');
  }
  if (!host && !url.hostname) host = String(env.PGHOST || '').toLowerCase();
  if (!database) database = String(env.PGDATABASE || '').toLowerCase();
  const names = host + '/' + database;
  if (/(^|[^a-z])(prod|production|mainnet|live)([^a-z]|$)/.test(names)) return true;
  if (env.NODE_ENV === 'production' || env.RENDER) return true;
  const localHost = (h) => !h || ['localhost', '127.0.0.1', '::1', '[::1]'].includes(h) || h.startsWith('/');
  // Check every host override the Postgres driver could use.
  const hosts = [host];
  try {
    for (const key of ['host', 'hostaddr']) hosts.push(...url.searchParams.getAll(key).map(decode));
  } catch {
    throw new Error('DATABASE_URL must be a valid Postgres connection URL.');
  }
  if (env.PGHOSTADDR) hosts.push(String(env.PGHOSTADDR).toLowerCase());
  return !hosts.every(localHost);
}

async function run(args, store, log = console.log) {
  const command = parse(args);
  if (command.command === 'delete') {
    if (!command.confirm) {
      const preview = await store.previewMemberDeletion(command.id);
      if (!preview) throw new Error('VeriPro member not found.');
      const name = Array.from(String(preview.member || '').trim());
      const wallet = String(preview.wallet || '');
      log('Dry run. Nothing was changed.');
      log(JSON.stringify({
        ...preview,
        member: name.length ? name[0] + '.' : '',
        wallet: wallet.length > 8 ? wallet.slice(0, 4) + '...' + wallet.slice(-4) : '',
      }, null, 2));
      return;
    }
    const deleted = await store.deleteMember(command.id);
    if (!deleted) throw new Error('VeriPro member not found.');
    log('VeriPro member deleted.');
    return;
  }
  const rows = await store.findDeletedConfidentialityAcceptances(command.address);
  log(JSON.stringify(rows.map((r) => ({
    version: r.version, textSha256: r.textSha256, acceptedAt: r.acceptedAt,
  })), null, 2));
}

async function main(args = process.argv.slice(2)) {
  if (args.length === 1 && args[0] === '--help') {
    console.log(USAGE);
    console.log('Add --production for production or any non-local database.');
    console.log('For a local database without SSL, set DATABASE_SSL=false.');
    return;
  }
  const command = parse(args);
  if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required.');
  if (isProductionDatabase(process.env.DATABASE_URL) && !command.production) {
    throw new Error('The target database looks like production. Add --production to continue.');
  }
  const { createMigrationPool } = require('../src/migrate');
  const { createPgVeriProStore } = require('../src/veriproStore');
  const pool = createMigrationPool(process.env.DATABASE_URL);
  try {
    await run(args, createPgVeriProStore({ pool }));
  } finally {
    await pool.end();
  }
}

if (require.main === module) {
  main().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}

module.exports = { run, main };
