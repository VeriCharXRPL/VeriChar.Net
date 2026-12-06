'use strict';

/**
 * Sign a VeriChar delivery statement locally (the manual path; Testnet).
 *
 *   WALLET_SEED=sEd... npm run statement:sign -- '<statement text from the page>'
 *   (or pipe the statement text, or the JSON the page offers, on stdin)
 *
 * Prints the JSON to paste back into the page:
 *   { "format": "verichar_statement_v1", "statement": "...", "public_key": "...", "signature": "..." }
 * The seed is read from your own machine's environment, used in memory, and never printed
 * or sent anywhere: this script makes no network request. Use a Testnet wallet only.
 */

const statements = require('./deliveryStatements');
const { walletFromSeed } = require('./seedWallet');

const keypairs = require(require.resolve('ripple-keypairs', { paths: [require.resolve('xrpl')] }));

async function readInput(argv) {
  if (argv[2]) return argv[2];
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
}

function statementFrom(raw) {
  const text = String(raw).replace(/\r\n/g, '\n');
  try {
    const parsed = JSON.parse(text);
    if (parsed && typeof parsed.statement === 'string') return parsed.statement;
  } catch {
    // not JSON: the statement text itself
  }
  return text.replace(/\n+$/, '');
}

function signStatement(raw, seed) {
  if (typeof seed !== 'string' || !seed.trim()) throw new Error('Set WALLET_SEED to your Testnet wallet seed.');
  const statement = statementFrom(raw);
  statements.parseStatement(statement); // refuse anything that is not a VeriChar statement
  const wallet = walletFromSeed(seed);
  const signature = keypairs.sign(Buffer.from(statement, 'utf8').toString('hex').toUpperCase(), wallet.privateKey).toUpperCase();
  return { format: statements.FORMAT_RAW, statement, public_key: wallet.publicKey.toUpperCase(), signature };
}

if (require.main === module) {
  readInput(process.argv)
    .then((raw) => {
      const out = signStatement(raw, process.env.WALLET_SEED);
      process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
    })
    .catch((error) => {
      console.error(`Could not sign: ${error.reason || error.message}`);
      process.exitCode = 1;
    });
}

module.exports = { signStatement, statementFrom };
