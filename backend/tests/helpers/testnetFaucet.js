'use strict';

/**
 * Live Testnet funding for tests: one faucet request per test file.
 * The first wallet comes from the faucet (src/client.js retries 429s with backoff);
 * every other wallet is a fresh key pair funded by a normal XRPL Payment from it.
 * Payment: https://xrpl.org/docs/references/protocol/transactions/types/payment
 * Accounts are created by receiving at least the base reserve in XRP:
 * https://xrpl.org/docs/concepts/accounts/reserves
 */

const { fundWallet, xrpl } = require('../../src/client');

const DEFAULT_DROPS_EACH = '20000000'; // 20 XRP: well above the Testnet base reserve

/**
 * @param {xrpl.Client} client
 * @param {number} count - number of funded wallets to return (>= 1)
 * @param {{ dropsEach?: string }} [opts]
 * @returns {Promise<xrpl.Wallet[]>}
 */
async function fundTestWallets(client, count, { dropsEach = DEFAULT_DROPS_EACH } = {}) {
  if (!Number.isInteger(count) || count < 1) throw new Error('count must be a positive integer');
  const { wallet: funder } = await fundWallet(client);
  const wallets = [funder];
  for (let i = 1; i < count; i += 1) {
    const wallet = xrpl.Wallet.generate();
    const response = await client.submitAndWait({
      TransactionType: 'Payment',
      Account: funder.address,
      Destination: wallet.address,
      Amount: dropsEach,
    }, { wallet: funder, autofill: true });
    const result = response.result.meta?.TransactionResult;
    if (result !== 'tesSUCCESS') throw new Error(`funding Payment failed: ${result}`);
    wallets.push(wallet);
  }
  return wallets;
}

module.exports = { fundTestWallets };
