'use strict';

const xrpl = require('xrpl');
const { XRPL_WS_URL } = require('./config');

/**
 * Create and connect an XRPL client to the active network's endpoint (config.js
 * XRPL_WS_URL: Testnet by default; Mainnet only after config.js, compliance.js and the
 * server.js readiness gate all allow it).
 * Caller must disconnect when done.
 * @returns {Promise<xrpl.Client>}
 */
async function connectClient() {
  const client = new xrpl.Client(XRPL_WS_URL);
  await client.connect();
  return client;
}

const FAUCET_RETRY = Object.freeze({ attempts: 6, baseDelayMs: 2000, maxDelayMs: 30000 });

function isFaucetRateLimit(error) {
  const text = `${error?.name || ''} ${error?.message || ''}`;
  return /429|Too Many Requests/i.test(text)
    || (error?.name === 'XRPLFaucetError' && /503|502|timeout/i.test(text));
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Fund a new wallet from the testnet faucet.
 * Retries only when the faucet rate-limits (HTTP 429) or is briefly unavailable,
 * with exponential backoff and jitter. Any other error is thrown at once.
 * @param {xrpl.Client} client
 * @param {{ attempts?: number, baseDelayMs?: number, maxDelayMs?: number }} [retry]
 * @returns {Promise<{ wallet: xrpl.Wallet, balance: string }>}
 */
async function fundWallet(client, retry = {}) {
  const { attempts, baseDelayMs, maxDelayMs } = { ...FAUCET_RETRY, ...retry };
  for (let attempt = 1; ; attempt += 1) {
    try {
      const result = await client.fundWallet();
      return { wallet: result.wallet, balance: result.balance };
    } catch (error) {
      if (attempt >= attempts || !isFaucetRateLimit(error)) throw error;
      const backoff = Math.min(maxDelayMs, baseDelayMs * 2 ** (attempt - 1));
      await sleep(backoff + Math.floor(Math.random() * baseDelayMs));
    }
  }
}

module.exports = {
  connectClient,
  fundWallet,
  isFaucetRateLimit,
  xrpl,
};
