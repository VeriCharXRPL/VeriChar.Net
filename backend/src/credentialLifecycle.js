'use strict';

/**
 * XLS-70 credential lifecycle for the organization-review credential: read, issue,
 * revoke, and reconcile against a fresh public-registry report. Testnet only.
 *
 * Checked against xrpl.org:
 * - CredentialCreate: Subject, CredentialType (hex, 1-64 bytes), optional Expiration
 *   (seconds since the Ripple Epoch) and URI (hex, 1-256 bytes); Account is the issuer.
 *   https://xrpl.org/docs/references/protocol/transactions/types/credentialcreate
 * - CredentialAccept: only the subject can accept.
 *   https://xrpl.org/docs/references/protocol/transactions/types/credentialaccept
 * - CredentialDelete: CredentialType, Subject and/or Issuer. The issuer or subject can
 *   delete at any time; anyone can delete an expired credential. That page lists a
 *   256-byte CredentialType maximum, but rippled's CredentialDelete::preflight returns
 *   temMALFORMED above kMaxCredentialTypeLength (64), matching the Credential entry and
 *   xrpl.js, so 64 bytes is enforced here.
 *   https://xrpl.org/docs/references/protocol/transactions/types/credentialdelete
 * - Credential entry: lsfAccepted 0x00010000, Expiration, URI.
 *   https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/credential
 * - ledger_entry "credential" { subject, issuer, credential_type }, entryNotFound if absent.
 *   https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/ledger-methods/ledger_entry
 * - Ripple Epoch time: https://xrpl.org/docs/references/protocol/data-types/basic-data-types
 * - Revocation by deleting the entry: https://xrpl.org/docs/concepts/decentralized-storage/credentials
 *
 * A credential records the issuer's claim. It is not an IRS determination, and this
 * module opens no product door in compliance.js.
 */

const xrpl = require('xrpl');
const { assertNetworkUrl } = require('./config');
const { attachAuditMemo } = require('./auditMemo');
const { CREDENTIAL_TYPE, LSF_ACCEPTED } = require('./organizationCredential');
const { assertCredentialsAllowed } = require('./credentialsPolicy');

const DAY = 24 * 60 * 60;
// IRS bulk files refresh monthly, so a credential should not outlive its evidence for long.
const DEFAULT_EXPIRATION_SECONDS = 31 * DAY;
const MAX_EXPIRATION_SECONDS = 90 * DAY;

function assertAddress(address, field) {
  if (!xrpl.isValidClassicAddress(address)) throw new Error(`${field} must be a classic XRPL address`);
}

function assertHexBlob(hex, field, maxBytes) {
  if (typeof hex !== 'string' || !/^([0-9A-Fa-f]{2})+$/.test(hex) || hex.length / 2 > maxBytes) {
    throw new Error(`${field} must be hex, 1-${maxBytes} bytes`);
  }
}

function resultOf(response) {
  return response?.result?.meta?.TransactionResult;
}

/** Latest validated ledger index and its close time (Ripple-epoch seconds). */
async function validatedLedger(client) {
  const response = await client.request({ command: 'ledger', ledger_index: 'validated' });
  const ledger = response.result?.ledger;
  const ledgerIndex = Number(response.result?.ledger_index ?? ledger?.ledger_index);
  const closeTime = ledger?.close_time;
  if (!Number.isSafeInteger(ledgerIndex) || !Number.isSafeInteger(closeTime)) {
    throw new Error('Could not read validated ledger close time.');
  }
  return { ledgerIndex, closeTime };
}

/**
 * Read the Credential entry from one validated ledger (index and close time come from
 * the same ledger, so `expired` is judged exactly as that ledger would judge it).
 * @returns {Promise<{ exists: boolean, accepted: boolean, expired: boolean,
 *   expiration: number|null, uri: string|null, ledgerIndex: number, closeTime: number }>}
 */
async function readCredentialOnLedger(client, { issuer, subject, credentialType = CREDENTIAL_TYPE } = {}) {
  assertAddress(issuer, 'issuer');
  assertAddress(subject, 'subject');
  assertHexBlob(credentialType, 'credentialType', 64);
  const { ledgerIndex, closeTime } = await validatedLedger(client);
  let node = null;
  try {
    const response = await client.request({
      command: 'ledger_entry',
      credential: { subject, issuer, credential_type: credentialType },
      ledger_index: ledgerIndex,
    });
    node = response.result.node;
  } catch (err) {
    if (err.data?.error !== 'entryNotFound') throw err;
  }
  if (!node) {
    return { exists: false, accepted: false, expired: false, expiration: null, uri: null, ledgerIndex, closeTime };
  }
  const expiration = node.Expiration ?? null;
  if (expiration !== null && !Number.isSafeInteger(expiration)) throw new Error('Credential expiration is invalid.');
  return {
    exists: true,
    accepted: (node.Flags & LSF_ACCEPTED) === LSF_ACCEPTED,
    expired: expiration !== null && closeTime > expiration,
    expiration,
    uri: node.URI ?? null,
    ledgerIndex,
    closeTime,
  };
}

/** Unsigned CredentialCreate. Expiration is an absolute Ripple-epoch time. */
function buildCredentialCreateTx({ issuer, subject, credentialType = CREDENTIAL_TYPE, expiration, uri, audit } = {}) {
  assertCredentialsAllowed();
  assertAddress(issuer, 'issuer');
  assertAddress(subject, 'subject');
  assertHexBlob(credentialType, 'credentialType', 64);
  const tx = { TransactionType: 'CredentialCreate', Account: issuer, Subject: subject, CredentialType: credentialType };
  if (expiration !== undefined) {
    if (!Number.isInteger(expiration) || expiration < 0 || expiration > 0xFFFFFFFF) {
      throw new Error('expiration must be a UInt32 Ripple-epoch time');
    }
    tx.Expiration = expiration;
  }
  if (uri !== undefined) {
    assertHexBlob(uri, 'uri', 256);
    tx.URI = uri.toUpperCase();
  }
  const withMemo = attachAuditMemo(tx, audit, 'credential-issue');
  xrpl.validate(withMemo);
  return withMemo;
}

/**
 * Unsigned CredentialDelete. `account` is the sender (issuer, subject, or anyone once
 * expired). Both Issuer and Subject are always set so the target is unambiguous.
 * Pass the result to multisig.prepareMultisigTx for a multi-signed issuer account.
 */
function buildCredentialDeleteTx({ account, issuer, subject, credentialType = CREDENTIAL_TYPE, audit } = {}) {
  assertCredentialsAllowed();
  assertAddress(account, 'account');
  assertAddress(issuer, 'issuer');
  assertAddress(subject, 'subject');
  assertHexBlob(credentialType, 'credentialType', 64);
  const tx = attachAuditMemo({
    TransactionType: 'CredentialDelete',
    Account: account,
    Issuer: issuer,
    Subject: subject,
    CredentialType: credentialType,
  }, audit, 'credential-delete');
  xrpl.validate(tx);
  return tx;
}

async function submitSigned(client, wallet, tx) {
  if (wallet.address !== tx.Account) throw new Error('signing wallet must be the transaction Account');
  const response = await client.submitAndWait(tx, { wallet, autofill: true });
  const result = resultOf(response);
  if (result !== 'tesSUCCESS') throw new Error(`${tx.TransactionType} failed: ${result}`);
  return response;
}

/** Revoke (delete) a credential with a directly signing wallet. */
async function revokeCredential(client, wallet, { issuer, subject, credentialType, audit } = {}) {
  assertCredentialsAllowed();
  assertNetworkUrl(client.url);
  return submitSigned(client, wallet, buildCredentialDeleteTx({
    account: wallet.address, issuer, subject, credentialType, audit,
  }));
}

/**
 * Pure decision: what should happen on-ledger for this report and state?
 * @returns {'issue'|'renew'|'revoke'|'noop'}
 */
function decideCredentialAction(state, report, { renewalWindowSeconds = MIN_CREDENTIAL_REMAINING_SECONDS } = {}) {
  if (!report.eligible) return state.exists ? 'revoke' : 'noop';
  if (!state.exists) return 'issue';
  if (state.expired) return 'renew';
  if (
    Number.isInteger(renewalWindowSeconds)
    && renewalWindowSeconds > 0
    && Number.isInteger(state.expiration)
    && Number.isInteger(state.closeTime)
    && (state.expiration - state.closeTime) < renewalWindowSeconds
  ) {
    return 'renew';
  }
  return 'noop';
}

function assertReport(report) {
  if (
    !report
    || typeof report.eligible !== 'boolean'
    || report.shouldRevoke !== !report.eligible
    || !Array.isArray(report.reasons)
    || (report.eligible && report.reasons.length > 0)
    || !report.auditData
    || typeof report.auditData !== 'object'
  ) {
    throw new Error('report must come from evaluatePublicRegistries');
  }
}

/**
 * Idempotent reconcile of the on-ledger credential with a fresh registry report.
 * - ineligible and present          -> CredentialDelete (verichar/credential-delete memo)
 * - eligible and absent             -> CredentialCreate (verichar/credential-issue memo)
 * - eligible and present but expired -> delete, then create (CredentialCreate would be tecDUPLICATE)
 * - already in the desired state    -> noop, no transaction
 * With `issuerWallet` it signs and submits. With only `issuer` it returns unsigned
 * transactions for an external (for example multi-signed) issuer.
 */
async function reconcileOrganizationCredential(client, {
  issuerWallet,
  issuer = issuerWallet?.address,
  subject,
  report,
  credentialType = CREDENTIAL_TYPE,
  expirationSeconds = DEFAULT_EXPIRATION_SECONDS,
  uri,
  codeHash,
} = {}) {
  assertCredentialsAllowed();
  assertNetworkUrl(client.url);
  assertReport(report);
  if (!Number.isInteger(expirationSeconds) || expirationSeconds < 1 || expirationSeconds > MAX_EXPIRATION_SECONDS) {
    throw new Error(`expirationSeconds must be 1-${MAX_EXPIRATION_SECONDS}`);
  }
  if (issuerWallet && issuerWallet.address !== issuer) throw new Error('issuerWallet must match issuer');

  const before = await readCredentialOnLedger(client, { issuer, subject, credentialType });
  const action = decideCredentialAction(before, report);
  const base = { action, reasons: report.reasons, before };
  if (action === 'noop') return { ...base, pendingAcceptance: before.exists && !before.accepted, txs: [] };

  const auditFor = (event, extra = {}) => codeHash && {
    codeHash,
    data: { event, issuer, subject, credentialType, registries: report.auditData, ...extra },
  };
  const txs = [];
  if (action === 'revoke' || action === 'renew') {
    txs.push(buildCredentialDeleteTx({
      account: issuer, issuer, subject, credentialType, audit: auditFor('credential-delete'),
    }));
  }
  if (action === 'issue' || action === 'renew') {
    // Bounded from the validated ledger's close time, not the local clock.
    const expiration = before.closeTime + expirationSeconds;
    txs.push(buildCredentialCreateTx({
      issuer, subject, credentialType, expiration, uri, audit: auditFor('credential-issue', { expiration }),
    }));
  }
  if (!issuerWallet) return { ...base, txs };

  const results = [];
  for (const tx of txs) {
    const response = await submitSigned(client, issuerWallet, tx);
    results.push({ TransactionType: tx.TransactionType, hash: response.result.hash, result: resultOf(response) });
  }
  const after = await readCredentialOnLedger(client, { issuer, subject, credentialType });
  return { ...base, txs, results, after };
}

const DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS = 24 * 60 * 60;
const SHIPMENT_CUTOFF_BUFFER_SECONDS = 72 * 60 * 60;
const MIN_FULFILLMENT_WINDOW_SECONDS = 24 * 60 * 60;
const MIN_SHIPPABLE_CANCEL_AFTER_SECONDS = SHIPMENT_CUTOFF_BUFFER_SECONDS + MIN_FULFILLMENT_WINDOW_SECONDS; // 96h
const MIN_CREDENTIAL_REMAINING_SECONDS = MIN_SHIPPABLE_CANCEL_AFTER_SECONDS + DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS; // 120h

/**
 * Guard against:
 * 1. Unaccepted XLS-70 credentials (lsfAccepted flag not set -> credential_not_accepted).
 * 2. Already-expired credentials (nowRipple > credentialExpiration -> recipient_credential_expired).
 * 3. The 96-hour unshippable-escrow deadlock: when enforceMinShippableWindow is active and
 *    nowRipple is provided, requires minCancelAfter = nowRipple + 72h (shipment cutoff) + 24h
 *    (MIN_FULFILLMENT_WINDOW_SECONDS), and if a credential expiration is present requires
 *    maxAllowedCancelAfter (credentialExpiration - 24h) >= minCancelAfter (at least 120h left
 *    on the credential; otherwise throws credential_window_too_short with remainingSeconds and
 *    requiredSeconds). Also rejects cancelAfter < minCancelAfter (cancel_after_within_shipment_cutoff).
 * 4. An escrow outliving the recipient's XLS-70 credential:
 *    enforces CancelAfter <= Credential.Expiration - bufferSeconds (default 24 hours).
 */
function assertCancelAfterWithinCredentialExpiration({
  cancelAfter,
  credentialExpiration,
  credentialAccepted,
  bufferSeconds = DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS,
  nowRipple = null,
  shipmentCutoffSeconds = SHIPMENT_CUTOFF_BUFFER_SECONDS,
  minFulfillmentWindowSeconds = MIN_FULFILLMENT_WINDOW_SECONDS,
  enforceMinShippableWindow = true,
} = {}) {
  if (credentialAccepted === false) {
    const err = new Error('recipient XLS-70 credential has not been accepted on-ledger (lsfAccepted not set)');
    err.code = 'credential_not_accepted';
    throw err;
  }
  const hasCredExp = credentialExpiration !== null && credentialExpiration !== undefined;
  const checkMinWindow = Boolean(enforceMinShippableWindow) && nowRipple !== null && nowRipple !== undefined;
  if (!hasCredExp && !checkMinWindow) {
    return { ok: true, checked: false };
  }
  if (!Number.isInteger(cancelAfter) || cancelAfter < 0) {
    const err = new Error('cancelAfter must be a non-negative integer Ripple-epoch timestamp');
    err.code = 'invalid_cancel_after';
    throw err;
  }
  if (hasCredExp && (!Number.isInteger(credentialExpiration) || credentialExpiration < 0)) {
    const err = new Error('credentialExpiration must be a non-negative integer Ripple-epoch timestamp');
    err.code = 'invalid_credential_expiration';
    throw err;
  }
  if (!Number.isInteger(bufferSeconds) || bufferSeconds < 0) {
    const err = new Error('bufferSeconds must be a non-negative integer');
    err.code = 'invalid_credential_buffer';
    throw err;
  }
  if (nowRipple !== null && nowRipple !== undefined && (!Number.isInteger(nowRipple) || nowRipple < 0)) {
    const err = new Error('nowRipple must be a non-negative integer');
    err.code = 'invalid_now_ripple';
    throw err;
  }
  if (!Number.isInteger(shipmentCutoffSeconds) || shipmentCutoffSeconds < 0) {
    const err = new Error('shipmentCutoffSeconds must be a non-negative integer');
    err.code = 'invalid_shipment_cutoff';
    throw err;
  }
  if (!Number.isInteger(minFulfillmentWindowSeconds) || minFulfillmentWindowSeconds < 0) {
    const err = new Error('minFulfillmentWindowSeconds must be a non-negative integer');
    err.code = 'invalid_min_fulfillment_window';
    throw err;
  }

  const minCancelAfter = checkMinWindow
    ? nowRipple + shipmentCutoffSeconds + minFulfillmentWindowSeconds
    : null;
  let maxAllowedCancelAfter = null;

  if (hasCredExp) {
    if (nowRipple !== null && nowRipple !== undefined && nowRipple > credentialExpiration) {
      const err = new Error('recipient XLS-70 credential is already expired');
      err.code = 'recipient_credential_expired';
      err.credentialExpiration = credentialExpiration;
      err.nowRipple = nowRipple;
      throw err;
    }
    maxAllowedCancelAfter = credentialExpiration - bufferSeconds;
    if (minCancelAfter !== null && maxAllowedCancelAfter < minCancelAfter) {
      const remainingSeconds = Math.max(0, credentialExpiration - nowRipple);
      const requiredSeconds = shipmentCutoffSeconds + minFulfillmentWindowSeconds + bufferSeconds;
      const err = new Error(
        `recipient XLS-70 credential remaining window (${remainingSeconds}s) is shorter than the required ${requiredSeconds}s (${Math.round(shipmentCutoffSeconds / 3600)}h shipment cutoff + ${Math.round(minFulfillmentWindowSeconds / 3600)}h fulfillment window + ${Math.round(bufferSeconds / 3600)}h credential buffer)`
      );
      err.code = 'credential_window_too_short';
      err.remainingSeconds = remainingSeconds;
      err.requiredSeconds = requiredSeconds;
      err.minCancelAfter = minCancelAfter;
      err.maxAllowedCancelAfter = maxAllowedCancelAfter;
      err.credentialExpiration = credentialExpiration;
      err.nowRipple = nowRipple;
      throw err;
    }
    if (cancelAfter > maxAllowedCancelAfter) {
      const err = new Error(
        `CancelAfter (${cancelAfter}) exceeds recipient credential expiration (${credentialExpiration}) minus safety buffer (${bufferSeconds}s)`
      );
      err.code = 'cancel_after_exceeds_credential_expiration';
      err.cancelAfter = cancelAfter;
      err.credentialExpiration = credentialExpiration;
      err.bufferSeconds = bufferSeconds;
      err.maxAllowedCancelAfter = maxAllowedCancelAfter;
      throw err;
    }
  }

  if (minCancelAfter !== null && cancelAfter < minCancelAfter) {
    const remainingSeconds = Math.max(0, cancelAfter - nowRipple);
    const requiredSeconds = shipmentCutoffSeconds + minFulfillmentWindowSeconds;
    const err = new Error(
      `CancelAfter (${cancelAfter}) leaves only ${remainingSeconds}s, below the minimum shippable window of ${requiredSeconds}s (${Math.round(shipmentCutoffSeconds / 3600)}h shipment cutoff + ${Math.round(minFulfillmentWindowSeconds / 3600)}h fulfillment window)`
    );
    err.code = 'cancel_after_within_shipment_cutoff';
    err.cancelAfter = cancelAfter;
    err.minCancelAfter = minCancelAfter;
    err.remainingSeconds = remainingSeconds;
    err.requiredSeconds = requiredSeconds;
    throw err;
  }

  return {
    ok: true,
    checked: true,
    cancelAfter,
    credentialExpiration: hasCredExp ? credentialExpiration : null,
    bufferSeconds,
    minCancelAfter,
    maxAllowedCancelAfter,
  };
}

module.exports = {
  DEFAULT_EXPIRATION_SECONDS,
  MAX_EXPIRATION_SECONDS,
  readCredentialOnLedger,
  buildCredentialCreateTx,
  buildCredentialDeleteTx,
  revokeCredential,
  decideCredentialAction,
  reconcileOrganizationCredential,
  DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS,
  SHIPMENT_CUTOFF_BUFFER_SECONDS,
  MIN_FULFILLMENT_WINDOW_SECONDS,
  MIN_SHIPPABLE_CANCEL_AFTER_SECONDS,
  MIN_CREDENTIAL_REMAINING_SECONDS,
  PROACTIVE_RENEWAL_WINDOW_SECONDS: MIN_CREDENTIAL_REMAINING_SECONDS,
  assertCancelAfterWithinCredentialExpiration,
};
