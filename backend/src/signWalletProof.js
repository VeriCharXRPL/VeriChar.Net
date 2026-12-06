'use strict';

/**
 * Sign a VeriChar wallet-ownership challenge locally (Testnet helper for the Charity Portal).
 *
 *   WALLET_SEED=sEd... npm run wallet-proof:sign -- '<challenge JSON from the portal>'
 *   (or pipe the challenge JSON on stdin)
 *
 * Prints { publicKey, signature } to paste into the portal. The seed is read from the
 * environment of your own machine, used in memory, and never printed or sent anywhere:
 * this script makes no network request. Use a Testnet wallet only.
 */

const { signOwnershipChallenge, challengeMessage } = require('./walletProof');
const { walletFromSeed } = require('./seedWallet');

async function readInput(argv) {
  if (argv[2]) return argv[2];
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
}

function signFromInput(raw, seed) {
  if (typeof seed !== 'string' || !seed.trim()) throw new Error('Set WALLET_SEED to your Testnet wallet seed.');
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('Pass the challenge JSON exactly as the portal shows it.');
  }
  const challenge = parsed && parsed.challenge ? parsed.challenge : parsed;
  const wallet = walletFromSeed(seed);
  const signed = signOwnershipChallenge(challenge, wallet);
  return { address: wallet.classicAddress, message: challengeMessage(challenge), ...signed };
}

if (require.main === module) {
  readInput(process.argv)
    .then((raw) => {
      const out = signFromInput(raw, process.env.WALLET_SEED);
      process.stdout.write(`${JSON.stringify({ publicKey: out.publicKey, signature: out.signature }, null, 2)}\n`);
    })
    .catch((error) => {
      console.error(`Could not sign: ${error.message}`);
      process.exitCode = 1;
    });
}

module.exports = { signFromInput };
