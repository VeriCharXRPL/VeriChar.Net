'use strict';

/**
 * Release a confirmed gift (Testnet): run on a fulfillment custodian's OWN computer.
 *
 *   FINISHER_SEED=sEd... FULFILLMENT=A022... npm run escrow:release -- release-package.json
 *   FINISHER_SEED=sEd... ESCROW_ENVELOPE_FILE=release-kit.json \
 *     ESCROW_KEY_SHARE_FILES=oracle-a-share.json,oracle-b-share.json \
 *     npm run escrow:release -- release-package.json
 *
 * Gifts made from stage 5 on carry a release kit made on the donor's own device
 * (releaseKit.js): ESCROW_ENVELOPE_FILE is that kit (GET /v1/custody/release-kits/<condition>)
 * or its sealedEnvelope alone, and each share file is what one oracle opened on its own
 * machine with its own private key (npm run oracle:keys -- open-share). Envelopes from the
 * retired release condition pool (v2) and escrow-bound envelopes (v1) still open.
 *
 * The release package comes from the charity portal or vendor page after the charity
 * confirms delivery. It holds an UNSIGNED EscrowFinish with a hash-only
 * verichar/vendor-pod-verified memo and no Fulfillment. This tool:
 *   1. checks the package (EscrowFinish, one VeriChar memo, no Fulfillment, Testnet);
 *   2. gets the fulfillment from FULFILLMENT, or recovers it from a sealed envelope and the
 *      custodians' key shares (fulfillmentCustody.recoverFulfillment, AAD-bound to this
 *      escrow), and checks it against the package's Condition;
 *   3. reads the escrow from the validated Testnet ledger and checks it still matches and
 *      that CancelAfter has not passed;
 *   4. sets Account to the finisher's own address (any account may submit EscrowFinish),
 *      autofills, floors the fee at the xrpl.org fulfillment minimum, signs locally, and
 *      submits; prints the transaction hash and explorer link.
 * Seeds, shares, and the fulfillment stay in this process. Nothing is sent to VeriChar.
 */

const fs = require('node:fs');
const xrpl = require('xrpl');
const { validateFulfillment } = require('./condition');
const { escrowFinishFeeDrops, resolveEscrowFinishFee } = require('./escrow');
const { recoverFulfillment } = require('./fulfillmentCustody');
const { fetchEscrowFacts } = require('./vendorVerification');
const { decodeAuditMemo } = require('./auditMemo');
const { walletFromSeed } = require('./seedWallet');

const EXPLORER_TX = 'https://testnet.xrpl.org/transactions/';

function checkPackage(pkg) {
  if (!pkg || typeof pkg !== 'object' || pkg.version !== 1 || pkg.network !== 'testnet') throw new Error('not a VeriChar Testnet release package');
  const tx = pkg.unsigned_escrow_finish;
  if (!tx || tx.TransactionType !== 'EscrowFinish') throw new Error('package has no EscrowFinish');
  if (tx.Fulfillment !== undefined || tx.TxnSignature !== undefined || tx.Signers !== undefined) throw new Error('package must be unsigned and carry no fulfillment');
  if (!Array.isArray(tx.Memos) || tx.Memos.length !== 1) throw new Error('package must carry exactly one VeriChar memo');
  const memo = decodeAuditMemo(tx.Memos[0]);
  if (memo.memoType !== 'verichar/vendor-pod-verified') throw new Error('package memo is not verichar/vendor-pod-verified');
  if (!pkg.escrow || pkg.escrow.owner !== tx.Owner || pkg.escrow.sequence !== tx.OfferSequence || pkg.escrow.condition !== tx.Condition) {
    throw new Error('package escrow fields disagree with the transaction');
  }
  return tx;
}

/**
 * The public terms a donor-made (v3) envelope is bound to, from the release package.
 * Packages name the need, the vendor, the gift tag, and (from this change on) the amount.
 */
function giftTermsFromPackage(pkg) {
  if (!pkg || !pkg.escrow) return {};
  return {
    needId: pkg.need_id,
    destination: pkg.escrow.destination,
    destinationTag: pkg.escrow.destination_tag,
    amountDrops: pkg.escrow.amount_drops,
  };
}

function fulfillmentFromEnv(env, tx, releasePackage = null) {
  if (env.FULFILLMENT) return env.FULFILLMENT.trim().toUpperCase();
  if (env.ESCROW_ENVELOPE_FILE && env.ESCROW_KEY_SHARE_FILES) {
    // Each share is the JSON object fulfillmentCustody.splitSecret produced
    // ({ v, threshold, x, y }), kept in its own file by the oracle (or custodian) it belongs to.
    const read = JSON.parse(fs.readFileSync(env.ESCROW_ENVELOPE_FILE, 'utf8'));
    const envelope = read && read.sealedEnvelope ? read.sealedEnvelope : read;
    if (read && read.condition && read.condition !== tx.Condition) throw new Error('the release kit is for a different escrow');
    const keyShares = env.ESCROW_KEY_SHARE_FILES.split(',').map((f) => f.trim()).filter(Boolean)
      .map((file) => JSON.parse(fs.readFileSync(file, 'utf8')));
    return recoverFulfillment({
      envelope, keyShares, owner: tx.Owner, offerSequence: tx.OfferSequence, condition: tx.Condition, ...giftTermsFromPackage(releasePackage),
    }).toUpperCase();
  }
  throw new Error('Set FULFILLMENT, or ESCROW_ENVELOPE_FILE and ESCROW_KEY_SHARE_FILES.');
}

/**
 * @param {{ client: xrpl.Client, wallet: xrpl.Wallet, releasePackage: object, fulfillment: string,
 *   maxFeeDrops?: string }} input
 * @returns {Promise<{ hash: string, result: string, explorerUrl: string }>}
 */
async function releaseFromPackage({ client, wallet, releasePackage, fulfillment, maxFeeDrops }) {
  const unsigned = checkPackage(releasePackage);
  if (!validateFulfillment(fulfillment, unsigned.Condition)) throw new Error('fulfillment does not match the condition');
  const facts = await fetchEscrowFacts(client, { owner: unsigned.Owner, sequence: unsigned.OfferSequence });
  if (!facts) throw new Error('escrow is no longer on the ledger (already finished or cancelled)');
  if (facts.condition !== unsigned.Condition || facts.destination !== releasePackage.escrow.destination) throw new Error('ledger escrow does not match the package');
  // Packages from stage 5 on name the need's destination tag; the ledger escrow must carry it.
  if (releasePackage.escrow.destination_tag !== undefined
    && (facts.destination_tag ?? null) !== (releasePackage.escrow.destination_tag ?? null)) {
    throw new Error('ledger escrow destination tag does not match the package');
  }
  if (releasePackage.escrow.amount_drops !== undefined) {
    const entry = await client.request({ command: 'ledger_entry', escrow: { owner: unsigned.Owner, seq: unsigned.OfferSequence }, ledger_index: 'validated' });
    if (String(entry.result.node.Amount) !== String(releasePackage.escrow.amount_drops)) throw new Error('ledger escrow amount does not match the package');
  }
  const ledger = await client.request({ command: 'ledger', ledger_index: 'validated' });
  if (Number.isInteger(facts.cancel_after) && ledger.result.ledger.close_time >= facts.cancel_after) {
    throw new Error('the refund window is open; EscrowFinish would fail (tecNO_PERMISSION)');
  }
  const fee = await client.request({ command: 'fee' });
  const minFee = escrowFinishFeeDrops(fulfillment, fee.result.drops.base_fee);
  const tx = {
    TransactionType: 'EscrowFinish',
    Account: wallet.address,
    Owner: unsigned.Owner,
    OfferSequence: unsigned.OfferSequence,
    Condition: unsigned.Condition,
    Fulfillment: fulfillment,
    Memos: unsigned.Memos,
  };
  xrpl.validate(tx);
  const prepared = await client.autofill(tx);
  prepared.Fee = resolveEscrowFinishFee(prepared.Fee, minFee, maxFeeDrops);
  const signed = wallet.sign(prepared);
  const submitted = await client.submitAndWait(signed.tx_blob);
  const result = submitted.result.meta?.TransactionResult;
  if (result !== 'tesSUCCESS') throw new Error(`EscrowFinish failed: ${result}`);
  const hash = String(submitted.result.hash || signed.hash).toUpperCase();
  return { hash, result, explorerUrl: `${EXPLORER_TX}${hash}` };
}

if (require.main === module) {
  (async () => {
    const file = process.argv[2];
    if (!file) throw new Error('Pass the release package file: npm run escrow:release -- release-package.json');
    if (!process.env.FINISHER_SEED) throw new Error('Set FINISHER_SEED to the Testnet wallet that will submit and pay the fee.');
    const releasePackage = JSON.parse(fs.readFileSync(file, 'utf8'));
    const fulfillment = fulfillmentFromEnv(process.env, checkPackage(releasePackage), releasePackage);
    const wallet = walletFromSeed(process.env.FINISHER_SEED);
    const { connectClient } = require('./client'); // refuses any non-Testnet endpoint
    const client = await connectClient();
    try {
      const out = await releaseFromPackage({ client, wallet, releasePackage, fulfillment, maxFeeDrops: process.env.MAX_FEE_DROPS });
      process.stdout.write(`Released on XRPL Testnet: ${out.hash}\n${out.explorerUrl}\n`);
    } finally {
      await client.disconnect();
    }
  })().catch((error) => {
    console.error(`Release failed: ${error.message}`);
    process.exitCode = 1;
  });
}

module.exports = { checkPackage, fulfillmentFromEnv, giftTermsFromPackage, releaseFromPackage };
