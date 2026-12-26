'use strict';

const xrpl = require('xrpl');
const { NETWORK, NETWORK_CONFIG, XRPL_WS_URL } = require('./config');

/**
 * Verify a connected XRPL client's reported network_id matches the active config network.
 * Fails closed on mismatch (Mainnet is 0, Testnet is 1).
 */
async function assertClientNetworkId(client, expectedNetworkId = NETWORK_CONFIG.networkId) {
  const response = await client.request({ command: 'server_info' });
  const reported = response?.result?.info?.network_id;
  if (reported === undefined || reported === null) return { verified: false, networkId: null };
  if (Number(reported) !== Number(expectedNetworkId)) {
    throw new Error(`XRPL network_id mismatch: expected ${expectedNetworkId} (${NETWORK}), got ${reported}`);
  }
  return { verified: true, networkId: Number(reported) };
}

/**
 * Create and connect an XRPL client to the active network's endpoint (config.js
 * XRPL_WS_URL: Testnet by default; Mainnet only after config.js, compliance.js and the
 * server.js readiness gate all allow it). Verifies server_info network_id on connect.
 * Caller must disconnect when done.
 * @returns {Promise<xrpl.Client>}
 */
async function connectClient({ verifyNetwork = true } = {}) {
  const client = new xrpl.Client(XRPL_WS_URL);
  await client.connect();
  if (verifyNetwork) {
    try {
      await assertClientNetworkId(client, NETWORK_CONFIG.networkId);
    } catch (error) {
      await client.disconnect().catch(() => {});
      throw error;
    }
  }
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
  const activeNetwork = retry.network || NETWORK;
  if (activeNetwork !== 'testnet') {
    throw new Error(`fundWallet is Testnet-only and is refused on ${activeNetwork}`);
  }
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
  assertClientNetworkId,
  fundWallet,
  isFaucetRateLimit,
  xrpl,
};
