'use strict';

/**
 * VeriChar 2-of-2 release account (XRPL multi-signing). Testnet helpers.
 *
 * Whitepaper v0.9 model: the donor creates the conditional escrow from their own
 * wallet; the two signers of VeriChar's own oracle (the vendor and the charity), neither
 * operated by VeriChar, must both confirm before EscrowFinish is submitted. This
 * module lets those two signers authorize
 * EscrowFinish together from a release account whose only signing method is their
 * signer list. VeriChar's own addresses can be excluded from that list, so VeriChar
 * never co-signs. Important: EscrowFinish can be sent by any account; the control
 * point is the fulfillment (see fulfillmentCustody.js). The multi-signature adds a
 * public, on-ledger record (the Signers array) that both signers approved the release.
 *
 * XRPL rules checked against xrpl.org:
 * - SignerListSet: SignerQuorum (UInt32, > 0, <= sum of weights, else temBAD_QUORUM),
 *   SignerEntries 1..32 members, no duplicates, the sending Account may not appear.
 *   https://xrpl.org/docs/references/protocol/transactions/types/signerlistset
 * - SignerWeight is UInt16 (max 65535); signers need not be funded accounts; a new
 *   signer list counts as one owner-reserve item (lsfOneOwnerCount).
 *   https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/signerlist
 *   https://xrpl.org/docs/concepts/accounts/reserves
 * - Multi-signed tx: SigningPubKey "", Signers array, total weight >= quorum,
 *   Fee >= (N + 1) x normal cost, all fields fixed before collecting signatures.
 *   https://xrpl.org/docs/concepts/accounts/multi-signing
 *   https://xrpl.org/docs/references/protocol/transactions/common-fields (Signers, up to 32)
 * - xrpl.js flow: client.autofill(tx, signerCount), wallet.sign(tx, true), xrpl.multisign.
 *   https://xrpl.org/docs/tutorials/how-tos/manage-account-settings/send-a-multi-signed-transaction
 *   https://xrpl.org/docs/tutorials/how-tos/manage-account-settings/set-up-multi-signing
 * - Fees: multi-signed = base x (1 + N); EscrowFinish with fulfillment and N signers =
 *   reference_fee x (signer_count + 33 + floor(fulfillment_bytes / 16)).
 *   https://xrpl.org/docs/concepts/transactions/transaction-cost
 *   https://xrpl.org/docs/concepts/payment-types/escrow  (EscrowFinish Transaction Cost)
 *   https://xrpl.org/docs/references/protocol/transactions/types/escrowfinish
 * - Disable master key: AccountSet SetFlag asfDisableMaster (4), signed by the master
 *   key, only after another signing method exists (else tecNO_ALTERNATIVE_KEY).
 *   https://xrpl.org/docs/tutorials/how-tos/manage-account-settings/disable-master-key-pair
 */

const { xrpl } = require('./client');
const { validateFulfillment } = require('./condition');
const { attachAuditMemo } = require('./auditMemo');

const MAX_SIGNER_ENTRIES = 32;
const MAX_SIGNER_WEIGHT = 65535;
const MAX_UINT32 = 4294967295;

/** VeriChar's own oracle, 2-of-2 default: the vendor signer and the charity signer, both required. */
const DOUBLE_ORACLE_POLICY = Object.freeze({ signerCount: 2, signerQuorum: 2, signerWeight: 1 });

function assertAddress(address, field) {
  if (typeof address !== 'string' || !xrpl.isValidClassicAddress(address)) {
    throw new Error(`${field} must be a valid classic XRPL address`);
  }
}

function assertPositiveIntString(value, field) {
  if (!/^\d+$/.test(String(value)) || BigInt(value) <= 0n) {
    throw new Error(`${field} must be a positive integer (drops)`);
  }
}

function assertSignerCount(signerCount) {
  if (!Number.isInteger(signerCount) || signerCount < 1 || signerCount > MAX_SIGNER_ENTRIES) {
    throw new Error(`signerCount must be an integer from 1 to ${MAX_SIGNER_ENTRIES}`);
  }
}

function engineResultOf(result) {
  return result?.meta?.TransactionResult || result?.engine_result;
}

/**
 * Normalize and validate signer entries for SignerListSet.
 * @param {string} account - the account that will own the signer list
 * @param {number} signerQuorum
 * @param {{ account: string, weight: number }[]} signers
 * @param {string[]} [excludedAccounts] - e.g. VeriChar operational addresses (never co-sign)
 */
function validateSignerList(account, signerQuorum, signers, excludedAccounts = []) {
  assertAddress(account, 'account');
  if (!Array.isArray(signers) || signers.length < 1 || signers.length > MAX_SIGNER_ENTRIES) {
    throw new Error(`signer list must have 1 to ${MAX_SIGNER_ENTRIES} entries`);
  }
  if (!Array.isArray(excludedAccounts)) {
    throw new Error('excludedAccounts must be an array of addresses');
  }
  const excluded = new Set(excludedAccounts);
  const seen = new Set();
  let totalWeight = 0;
  for (const signer of signers) {
    assertAddress(signer?.account, 'signer account');
    if (signer.account === account) {
      throw new Error('the signer list owner may not appear in its own signer list');
    }
    if (excluded.has(signer.account)) {
      throw new Error(`signer ${signer.account} is excluded from this signer list`);
    }
    if (seen.has(signer.account)) {
      throw new Error(`duplicate signer ${signer.account}`);
    }
    seen.add(signer.account);
    if (!Number.isInteger(signer.weight) || signer.weight < 1 || signer.weight > MAX_SIGNER_WEIGHT) {
      throw new Error(`signer weight must be an integer from 1 to ${MAX_SIGNER_WEIGHT}`);
    }
    totalWeight += signer.weight;
  }
  if (!Number.isInteger(signerQuorum) || signerQuorum < 1 || signerQuorum > MAX_UINT32) {
    throw new Error('signerQuorum must be a positive integer (0 deletes a list and is not supported here)');
  }
  if (signerQuorum > totalWeight) {
    throw new Error(`signerQuorum ${signerQuorum} exceeds total signer weight ${totalWeight} (temBAD_QUORUM)`);
  }
  return {
    totalWeight,
    signers: signers
      .map(({ account: a, weight }) => ({ account: a, weight }))
      .sort((x, y) => (x.account < y.account ? -1 : x.account > y.account ? 1 : 0)),
  };
}

/**
 * Build a SignerListSet transaction with an optional verichar/signer-list-set memo.
 * Default memo data hashes { account, signerQuorum, signers } (addresses + weights only).
 */
function buildSignerListSetTx({ account, signerQuorum, signers, excludedAccounts, audit } = {}) {
  const normalized = validateSignerList(account, signerQuorum, signers, excludedAccounts);
  const tx = attachAuditMemo({
    TransactionType: 'SignerListSet',
    Account: account,
    SignerQuorum: signerQuorum,
    SignerEntries: normalized.signers.map((s) => ({
      SignerEntry: { Account: s.account, SignerWeight: s.weight },
    })),
  }, audit && {
    codeHash: audit.codeHash,
    data: audit.data ?? { account, signerQuorum, signers: normalized.signers },
  }, 'signer-list-set');
  xrpl.validate(tx);
  return tx;
}

async function submitSingleSigned(client, wallet, tx, label) {
  const prepared = await client.autofill(tx);
  const signed = wallet.sign(prepared);
  const response = await client.submitAndWait(signed.tx_blob);
  const engineResult = engineResultOf(response.result);
  if (engineResult !== 'tesSUCCESS') {
    throw new Error(`${label} failed: ${engineResult}`);
  }
  return { result: response.result, hash: response.result.hash || signed.hash, tx: prepared };
}

/** Sign (with the account's own key) and submit a SignerListSet. */
async function submitSignerListSet(client, wallet, opts) {
  if (!wallet || wallet.address !== opts?.account) {
    throw new Error('wallet must belong to opts.account');
  }
  return submitSingleSigned(client, wallet, buildSignerListSetTx(opts), 'SignerListSet');
}

/** Read the validated signer list, regular key, and master-key flag of an account. */
async function getSigningSetup(client, account) {
  assertAddress(account, 'account');
  const response = await client.request({
    command: 'account_info',
    account,
    ledger_index: 'validated',
    signer_lists: true,
    api_version: 2,
  });
  const result = response.result;
  const list = result.signer_lists?.[0] || result.account_data?.signer_lists?.[0] || null;
  return {
    validated: result.validated === true,
    disableMasterKey: result.account_flags?.disableMasterKey === true,
    regularKey: typeof result.account_data?.RegularKey === 'string' ? result.account_data.RegularKey : null,
    signerQuorum: list ? list.SignerQuorum : null,
    signers: list
      ? list.SignerEntries.map((e) => ({ account: e.SignerEntry.Account, weight: e.SignerEntry.SignerWeight }))
      : [],
  };
}

function sameSignerList(actual, expected) {
  if (actual.signerQuorum !== expected.signerQuorum) return false;
  if (actual.signers.length !== expected.signers.length) return false;
  const want = new Map(expected.signers.map((s) => [s.account, s.weight]));
  return actual.signers.every((s) => want.get(s.account) === s.weight);
}

/**
 * Pre-flight before asfDisableMaster (xrpl.org, Disable Master Key Pair: confirm another
 * way to sign exists and works before locking the master key). Reads the validated
 * ledger and throws unless a regular key or a satisfiable signer list is in place.
 * When expectedSignerList / expectedRegularKey are given, the on-ledger setup must match
 * them exactly, so a stale or tampered signer list is never locked in.
 *
 * Honest limit: this proves the alternative is configured as expected, not that its
 * holders can sign. A signed test transaction from the alternative signers is still the
 * operator's job before Mainnet (see KEY_CEREMONY_PROTOCOL.md).
 *
 * @param {xrpl.Client} client
 * @param {string} account
 * @param {{ expectedSignerList?: { signerQuorum: number, signers: { account: string, weight: number }[] },
 *   expectedRegularKey?: string }} [opts]
 * @returns {Promise<object>} the validated signing setup
 */
async function assertAlternativeSigningReady(client, account, { expectedSignerList, expectedRegularKey } = {}) {
  const setup = await getSigningSetup(client, account);
  if (!setup.validated) {
    throw new Error('master-key pre-flight: account_info is not from a validated ledger');
  }
  if (setup.disableMasterKey) {
    throw new Error('master-key pre-flight: master key is already disabled');
  }
  const totalWeight = setup.signers.reduce((sum, s) => sum + s.weight, 0);
  const signerListUsable = setup.signerQuorum !== null && setup.signerQuorum > 0
    && setup.signers.length > 0 && totalWeight >= setup.signerQuorum
    && !setup.signers.some((s) => s.account === account);
  const regularKeyUsable = setup.regularKey !== null && setup.regularKey !== account;
  if (!signerListUsable && !regularKeyUsable) {
    throw new Error('master-key pre-flight: no regular key or satisfiable signer list on the validated ledger');
  }
  if (expectedSignerList) {
    if (!signerListUsable || !sameSignerList(setup, expectedSignerList)) {
      throw new Error('master-key pre-flight: on-ledger signer list does not match the expected list');
    }
  }
  if (expectedRegularKey !== undefined) {
    assertAddress(expectedRegularKey, 'expectedRegularKey');
    if (setup.regularKey !== expectedRegularKey) {
      throw new Error('master-key pre-flight: on-ledger regular key does not match the expected key');
    }
  }
  return setup;
}

/**
 * Disable the master key so the signer list is the only way to authorize the
 * release account. xrpl.org: must be signed by the master key, after a signer list exists.
 * Always runs assertAlternativeSigningReady first; nothing is signed if it fails.
 */
async function disableMasterKey(client, wallet, { audit, expectedSignerList, expectedRegularKey } = {}) {
  if (!wallet || typeof wallet.address !== 'string') throw new Error('wallet is required');
  await assertAlternativeSigningReady(client, wallet.address, { expectedSignerList, expectedRegularKey });
  const tx = attachAuditMemo({
    TransactionType: 'AccountSet',
    Account: wallet.address,
    SetFlag: xrpl.AccountSetAsfFlags.asfDisableMaster,
  }, audit && {
    codeHash: audit.codeHash,
    data: audit.data ?? { account: wallet.address, setFlag: 'asfDisableMaster' },
  }, 'account-set');
  xrpl.validate(tx);
  return submitSingleSigned(client, wallet, tx, 'AccountSet asfDisableMaster');
}

/**
 * Minimum fee in drops (before load scaling) for a multi-signed transaction.
 * - Without fulfillment: reference x (1 + N)
 * - EscrowFinish with fulfillment: reference x (N + 33 + floor(bytes / 16))
 * @param {{ referenceFeeDrops?: string|number, signerCount: number, fulfillmentHex?: string }} opts
 * @returns {string}
 */
function calculateMultisigFeeDrops({ referenceFeeDrops = '10', signerCount, fulfillmentHex } = {}) {
  assertPositiveIntString(referenceFeeDrops, 'referenceFeeDrops');
  assertSignerCount(signerCount);
  const reference = BigInt(referenceFeeDrops);
  const n = BigInt(signerCount);
  if (fulfillmentHex == null) {
    return (reference * (1n + n)).toString();
  }
  if (typeof fulfillmentHex !== 'string' || !/^(?:[0-9a-f]{2})+$/i.test(fulfillmentHex)) {
    throw new Error('fulfillmentHex must be non-empty, even-length hexadecimal');
  }
  const bytes = BigInt(fulfillmentHex.length / 2);
  return (reference * (n + 33n + bytes / 16n)).toString();
}

async function referenceFee(client) {
  const response = await client.request({ command: 'fee' });
  const drops = response.result?.drops?.base_fee;
  assertPositiveIntString(drops, 'ledger base_fee');
  return String(drops);
}

/**
 * Fill every field before any signature is collected (xrpl.org: no auto-fill while
 * multi-signing). Fee is at least the xrpl.org minimum for signerCount signatures.
 */
async function prepareMultisigTx(client, tx, signerCount) {
  assertSignerCount(signerCount);
  if (tx.Signers || tx.TxnSignature) {
    throw new Error('transaction must be unsigned before preparing for multi-signing');
  }
  const prepared = await client.autofill({ ...tx, SigningPubKey: '' }, signerCount);
  const minFee = calculateMultisigFeeDrops({
    referenceFeeDrops: await referenceFee(client),
    signerCount,
    fulfillmentHex: tx.TransactionType === 'EscrowFinish' ? tx.Fulfillment : undefined,
  });
  if (BigInt(prepared.Fee) < BigInt(minFee)) prepared.Fee = minFee;
  prepared.SigningPubKey = '';
  xrpl.validate(prepared);
  return prepared;
}

/** One signer's contribution (wallet.sign(tx, true)). Returns a signed blob for that signer only. */
function signMultisigTx(wallet, preparedTx) {
  if (preparedTx.SigningPubKey !== '' || preparedTx.Signers || preparedTx.TxnSignature) {
    throw new Error('prepared transaction must have SigningPubKey "" and no signatures');
  }
  if (!preparedTx.Fee || preparedTx.Sequence == null) {
    throw new Error('prepared transaction must have Fee and Sequence fixed before signing');
  }
  const signed = wallet.sign(preparedTx, true);
  return { tx_blob: signed.tx_blob, signer: wallet.classicAddress };
}

/**
 * Combine individual signatures with xrpl.multisign. When signerList is given,
 * every signer must be on it and the combined weight must meet the quorum.
 * @param {string[]} blobs
 * @param {{ signerQuorum: number, signers: { account: string, weight: number }[] }} [signerList]
 */
function combineMultisigTxs(blobs, signerList) {
  if (!Array.isArray(blobs) || blobs.length < 1 || blobs.length > MAX_SIGNER_ENTRIES) {
    throw new Error(`need 1 to ${MAX_SIGNER_ENTRIES} signed blobs`);
  }
  const txBlob = xrpl.multisign(blobs);
  const tx = xrpl.decode(txBlob);
  if (tx.SigningPubKey !== '') {
    throw new Error('combined transaction must have SigningPubKey ""');
  }
  const accounts = tx.Signers.map((s) => s.Signer.Account);
  if (new Set(accounts).size !== accounts.length) {
    throw new Error('duplicate signer in combined transaction');
  }
  if (signerList) {
    const weights = new Map(signerList.signers.map((s) => [s.account, s.weight]));
    let weight = 0;
    for (const a of accounts) {
      if (!weights.has(a)) throw new Error(`signer ${a} is not on the signer list`);
      weight += weights.get(a);
    }
    if (weight < signerList.signerQuorum) {
      throw new Error(`signer weight ${weight} is below quorum ${signerList.signerQuorum}`);
    }
  }
  if (BigInt(tx.Fee) < BigInt(calculateMultisigFeeDrops({
    referenceFeeDrops: '10',
    signerCount: accounts.length,
    fulfillmentHex: tx.TransactionType === 'EscrowFinish' ? tx.Fulfillment : undefined,
  }))) {
    throw new Error('Fee is below the unscaled xrpl.org minimum for this many signatures');
  }
  return { tx_blob: txBlob, tx, hash: xrpl.hashes.hashSignedTx(txBlob), signers: accounts };
}

/**
 * EscrowFinish sent from the multi-signed release account. Checks the fulfillment
 * against the on-chain condition locally before anything is signed.
 */
function buildMultisigEscrowFinishTx({ account, owner, offerSequence, condition, fulfillment, audit } = {}) {
  assertAddress(account, 'account');
  assertAddress(owner, 'owner');
  if (!Number.isInteger(offerSequence) || offerSequence < 0 || offerSequence > MAX_UINT32) {
    throw new Error('offerSequence must be a UInt32');
  }
  if (!validateFulfillment(fulfillment, condition)) {
    throw new Error('fulfillment does not match condition');
  }
  const tx = attachAuditMemo({
    TransactionType: 'EscrowFinish',
    Account: account,
    Owner: owner,
    OfferSequence: offerSequence,
    Condition: String(condition).toUpperCase(),
    Fulfillment: String(fulfillment).toUpperCase(),
  }, audit && {
    codeHash: audit.codeHash,
    data: audit.data ?? { condition: String(condition).toUpperCase(), offerSequence, owner, releaseAccount: account },
  }, 'escrow-finish');
  xrpl.validate(tx);
  return tx;
}

/** Submit a combined multi-signed blob and require tesSUCCESS. */
async function submitMultisigned(client, txBlob) {
  const response = await client.submitAndWait(txBlob);
  const engineResult = engineResultOf(response.result);
  if (engineResult !== 'tesSUCCESS') {
    throw new Error(`multi-signed ${response.result.tx_json?.TransactionType || 'transaction'} failed: ${engineResult}`);
  }
  return response.result;
}

module.exports = {
  MAX_SIGNER_ENTRIES,
  MAX_SIGNER_WEIGHT,
  DOUBLE_ORACLE_POLICY,
  validateSignerList,
  buildSignerListSetTx,
  submitSignerListSet,
  disableMasterKey,
  assertAlternativeSigningReady,
  getSigningSetup,
  calculateMultisigFeeDrops,
  prepareMultisigTx,
  signMultisigTx,
  combineMultisigTxs,
  buildMultisigEscrowFinishTx,
  submitMultisigned,
};
