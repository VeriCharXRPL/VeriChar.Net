'use strict';

/**
 * LEGACY: kept only for vendor keys registered earlier from a key file. New vendor keys
 * live only in the account vault, and the vendor releases with "Release now" on the
 * vendor page after one vault unlock.
 *
 * Own-oracle auto-release engine (Testnet): runs on the VENDOR's OWN machine, never on
 * VeriChar's. It makes release automatic without giving anyone custody:
 *
 *   VENDOR_SEED=sEd... VENDOR_RELEASE_KEY_FILE=./my-release-key/private-key.jwk.json \
 *   VERICHAR_API=https://api.verichar.net npm run oracle:auto-release [-- --once]
 *
 * Loop (every POLL_SECONDS, default 30):
 *   1. GET /v1/custody/release-queue?vendor=<vendor address>: the vendor's linked gifts.
 *   2. A gift is "ready" only when the vendor's delivery proof was confirmed by the charity
 *      wallet (deliveryApi.js release gate) AND the charity re-locked its half of the
 *      release key to this vendor's registered key (oracle-rules R35). Others are skipped.
 *   3. For a ready gift, on this machine only: open the vendor share and the charity half
 *      with the vendor private key, rebuild the sealing key, open the donor-made envelope,
 *      and check the fulfillment derives the escrow's Condition (R36,
 *      releaseKit.recoverFulfillmentAsVendor).
 *   4. releaseEscrow.releaseFromPackage: re-read the escrow on the validated ledger (same
 *      condition, destination, gift tag, amount; CancelAfter not passed), floor the fee at
 *      the xrpl.org fulfillment minimum (R37), sign with the vendor wallet and submit
 *      EscrowFinish. Funds can only go to the escrow Destination (this vendor).
 *   5. POST /v1/deliveries/escrows/<id>/check so VeriChar records the outcome from the ledger.
 *
 * Idempotent: the validated ledger is the source of truth. An escrow that is no longer on
 * the ledger is never submitted again (it is recorded via the check route). A gift that
 * succeeded in this process is not retried; a failed attempt is retried with backoff
 * (30 s doubling, capped at 30 min, at most MAX_ATTEMPTS times) and its error is reported.
 * Seeds, private keys, shares and fulfillments stay in this process; VeriChar receives none.
 *
 * xrpl.org: https://xrpl.org/docs/references/protocol/transactions/types/escrowfinish
 * (anyone may submit; the fulfillment is the control; fee floor for fulfillments),
 * https://xrpl.org/docs/concepts/transactions/reliable-transaction-submission
 */

const kitLib = require('./releaseKit');
const { releaseFromPackage } = require('./releaseEscrow');

const MAX_ATTEMPTS = 8;
const BASE_BACKOFF_MS = 30_000;
const MAX_BACKOFF_MS = 30 * 60_000;

/** A tiny fetch client for the public VeriChar routes the engine uses. */
function createHttpApi(base, fetchImpl = globalThis.fetch, { accountSession = null } = {}) {
  async function call(method, route) {
    const res = await fetchImpl(new URL(route, base), { method, headers: { ...(method === 'POST' ? { 'content-type': 'application/json' } : {}), ...(accountSession ? { 'x-verichar-account-session': typeof accountSession === 'function' ? await accountSession() : accountSession } : {}) }, body: method === 'POST' ? '{}' : undefined });
    const json = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(`${method} ${route} answered ${res.status} ${json.error || ''}`.trim());
    return json;
  }
  return {
    releaseQueue: (vendor) => call('GET', `/v1/custody/release-queue?vendor=${encodeURIComponent(vendor)}`),
    checkEscrow: (escrowId) => call('POST', `/v1/deliveries/escrows/${escrowId}/check`),
  };
}

/**
 * @param {{ api: { releaseQueue: Function, checkEscrow: Function }, client: object, wallet: object,
 *   vendorPrivateKeyJwk: object, maxFeeDrops?: string, now?: () => number,
 *   release?: Function, log?: (line: string) => void }} deps
 */
function createReleaseEngine({ api, client, wallet, vendorPrivateKeyJwk, maxFeeDrops, now = Date.now, release = releaseFromPackage, log = () => {} }) {
  if (!wallet || typeof wallet.address !== 'string') throw new Error('the vendor wallet is required');
  if (!vendorPrivateKeyJwk || typeof vendorPrivateKeyJwk.d !== 'string') throw new Error('the vendor release private key is required');
  const attempts = new Map(); // condition -> { count, nextAt, lastError, done }

  async function recordOutcome(escrowId) {
    try {
      await api.checkEscrow(escrowId);
    } catch (error) {
      log(`could not record the outcome for escrow ${escrowId}: ${error.message}`);
    }
  }

  async function releaseOne(gift) {
    const { condition } = gift;
    const state = attempts.get(condition) || { count: 0, nextAt: 0, lastError: null, done: false };
    attempts.set(condition, state);
    if (state.done) return { condition, outcome: 'already_submitted' };
    if (state.count >= MAX_ATTEMPTS) return { condition, outcome: 'gave_up', error: state.lastError };
    if (now() < state.nextAt) return { condition, outcome: 'backing_off', error: state.lastError };
    state.count += 1;
    const escrowId = gift.release.escrow && gift.release.escrow.id;
    try {
      if (gift.gift.destination !== wallet.address) throw new Error('this gift pays a different vendor');
      if (!gift.release.releasePackage) throw new Error('the gift has no release package');
      const fulfillment = await kitLib.recoverFulfillmentAsVendor({
        kit: gift,
        charityHalf: gift.charityHalf,
        vendorPrivateKeyJwk,
        expectedBinding: {
          condition, needId: gift.gift.needId, destination: gift.gift.destination,
          destinationTag: gift.gift.destinationTag, amountDrops: gift.gift.amountDrops,
        },
      });
      const out = await release({ client, wallet, releasePackage: gift.release.releasePackage, fulfillment, maxFeeDrops });
      state.done = true;
      state.lastError = null;
      log(`released ${condition.slice(0, 16)}… EscrowFinish ${out.hash}`);
      if (escrowId) await recordOutcome(escrowId);
      return { condition, escrowId, outcome: 'released', txHash: out.hash, explorerUrl: out.explorerUrl };
    } catch (error) {
      const message = String(error && error.message ? error.message : error);
      if (/no longer on the ledger/.test(message)) {
        // Already finished (by this engine earlier, or anyone holding the fulfillment) or refunded.
        state.done = true;
        if (escrowId) await recordOutcome(escrowId);
        return { condition, escrowId, outcome: 'already_closed' };
      }
      const permanent = /refund window is open|refund window opens within|does not match|different vendor|authentication failed|fulfillment_mismatch|locked to a different key/.test(message);
      state.lastError = message;
      if (permanent) state.count = MAX_ATTEMPTS;
      state.nextAt = now() + Math.min(MAX_BACKOFF_MS, BASE_BACKOFF_MS * 2 ** (state.count - 1));
      log(`release of ${condition.slice(0, 16)}… failed (attempt ${state.count}): ${message}`);
      return { condition, escrowId, outcome: permanent ? 'failed_permanently' : 'failed', error: message };
    }
  }

  /** One pass over the vendor's release queue. Gifts are released one at a time (account Sequence). */
  async function runOnce() {
    const queue = await api.releaseQueue(wallet.address);
    const results = [];
    for (const gift of queue.gifts || []) {
      if (!gift || !gift.release || gift.release.state !== 'ready') continue;
      results.push(await releaseOne(gift));
    }
    return results;
  }

  return { runOnce, attempts };
}

if (require.main === module) {
  (async () => {
    const fs = require('node:fs');
    const { walletFromSeed } = require('./seedWallet');
    const { connectClient } = require('./client'); // connects only to the active network's allowlisted endpoint (config.js assertNetworkUrl)
    for (const k of ['VENDOR_SEED', 'VENDOR_RELEASE_KEY_FILE', 'VERICHAR_API']) if (!process.env[k]) throw new Error(`Set ${k}.`);
    const wallet = walletFromSeed(process.env.VENDOR_SEED);
    const vendorPrivateKeyJwk = JSON.parse(fs.readFileSync(process.env.VENDOR_RELEASE_KEY_FILE, 'utf8'));
    const once = process.argv.includes('--once');
    const pollMs = Math.max(10, Number(process.env.POLL_SECONDS || 30)) * 1000;
    const client = await connectClient();
    const engine = createReleaseEngine({
      api: createHttpApi(process.env.VERICHAR_API, globalThis.fetch, { accountSession: process.env.VERICHAR_ACCOUNT_SESSION || null }), client, wallet, vendorPrivateKeyJwk,
      maxFeeDrops: process.env.MAX_FEE_DROPS, log: (line) => process.stdout.write(`${new Date().toISOString()} ${line}\n`),
    });
    try {
      do {
        try {
          await engine.runOnce();
        } catch (error) {
          process.stderr.write(`release queue unavailable: ${error.message}\n`);
        }
        if (!once) await new Promise((r) => setTimeout(r, pollMs));
      } while (!once);
    } finally {
      await client.disconnect();
    }
  })().catch((error) => {
    process.stderr.write(`Auto-release stopped: ${error.message}\n`);
    process.exitCode = 1;
  });
}

module.exports = { createReleaseEngine, createHttpApi, MAX_ATTEMPTS };
