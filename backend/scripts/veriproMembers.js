'use strict';

/**
 * Operator command for manual VeriPro deletion requests.
 *   node scripts/veriproMembers.js delete <member-id> --confirm DELETE
 *   node scripts/veriproMembers.js find <wallet-address>
 */

async function run(args, store, log = console.log) {
  if (args.length === 4 && args[0] === 'delete' && args[2] === '--confirm' && args[3] === 'DELETE') {
    const deleted = await store.deleteMember(args[1]);
    if (!deleted) throw new Error('VeriPro member not found.');
    log('VeriPro member deleted.');
    return;
  }
  if (args.length === 2 && args[0] === 'find') {
    const rows = await store.findDeletedConfidentialityAcceptances(args[1]);
    log(JSON.stringify(rows.map((r) => ({
      version: r.version, textSha256: r.textSha256, acceptedAt: r.acceptedAt, platform: r.platform,
    })), null, 2));
    return;
  }
  throw new Error('Usage: node scripts/veriproMembers.js delete <member-id> --confirm DELETE | find <wallet-address>');
}

if (require.main === module) {
  (async () => {
    if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required.');
    const { createMigrationPool } = require('../src/migrate');
    const { createPgVeriProStore } = require('../src/veriproStore');
    const pool = createMigrationPool(process.env.DATABASE_URL);
    try {
      await run(process.argv.slice(2), createPgVeriProStore({ pool }));
    } finally {
      await pool.end();
    }
  })().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}

module.exports = { run };
