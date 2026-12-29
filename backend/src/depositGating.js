'use strict';

/**
 * Deposit Authorization gating by XLS-70 credentials, and a Permissioned Domain gate
 * check, for a recipient account (charity or vendor). Testnet helpers.
 *
 * Checked against xrpl.org:
 * - AccountSet SetFlag asfDepositAuth (9) enables Deposit Authorization; AccountRoot
 *   lsfDepositAuth is 0x01000000.
 *   https://xrpl.org/docs/references/protocol/transactions/types/accountset
 *   https://xrpl.org/docs/concepts/accounts/depositauth
 * - With DepositAuth on, a Payment or EscrowFinish deposits only if sent by the
 *   destination itself (EscrowFinish) or by a preauthorized sender. EscrowCancel always
 *   returns XRP to the escrow owner. https://xrpl.org/docs/concepts/accounts/depositauth
 * - DepositPreauth: exactly one of Authorize, AuthorizeCredentials, Unauthorize,
 *   UnauthorizeCredentials; each credential is { Credential: { Issuer, CredentialType } }.
 *   https://xrpl.org/docs/references/protocol/transactions/types/depositpreauth
 * - DepositPreauth entry: AuthorizeCredentials holds 1-8 credentials, and the sender must
 *   hold ALL of them. https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/depositpreauth
 * - The sender proves it with CredentialIDs (Credential ledger entry IDs) on the Payment
 *   or EscrowFinish; the set must match the preauthorized set exactly.
 *   https://xrpl.org/docs/references/protocol/transactions/types/payment
 *   https://xrpl.org/docs/references/protocol/transactions/types/escrowfinish
 * - deposit_authorized (source_account, destination_account, credentials, ledger_index):
 *   https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/path-and-order-book-methods/deposit_authorized
 * - PermissionedDomain entry: Owner, AcceptedCredentials (1-10). Access = holding at
 *   least one matching credential that is accepted and not expired; rippled's
 *   permissioned_dex::accountInDomain also treats the domain Owner as in the domain, and
 *   credentials::checkExpired treats a credential as expired when parent close time > Expiration.
 *   https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/permissioneddomain
 *   https://xrpl.org/docs/concepts/tokens/decentralized-exchange/permissioned-domains
 *   https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/credential
 * - ledger_entry "permissioned_domain" and "credential":
 *   https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/ledger-methods/ledger_entry
 *
 * Opens no product door in compliance.js. Submitting helpers refuse non-Testnet URLs.
 */

const xrpl = require('xrpl');
const { assertNetworkUrl } = require('./config');
const { attachAuditMemo } = require('./auditMemo');
const { CREDENTIAL_TYPE, LSF_ACCEPTED } = require('./organizationCredential');
const { assertCredentialsAllowed } = require('./credentialsPolicy');

const ASF_DEPOSIT_AUTH = 9;
const LSF_DEPOSIT_AUTH = 0x01000000;
// xrpl.org AccountRoot flags: lsfRequireDestTag (asfRequireDest) is 0x00020000.
const LSF_REQUIRE_DEST_TAG = 0x00020000;
const MAX_PREAUTH_CREDENTIALS = 8;
const MAX_DOMAIN_CREDENTIALS = 10;

function assertAddress(address, field) {
  if (typeof address !== 'string' || !xrpl.isValidClassicAddress(address)) {
    throw new Error(`${field} must be a classic XRPL address`);
  }
}

function assertCredentialType(hex) {
  if (typeof hex !== 'string' || !/^([0-9A-Fa-f]{2}){1,64}$/.test(hex)) {
    throw new Error('credentialType must be hex, 1-64 bytes');
  }
}

function assertHash256(hex, field) {
  if (typeof hex !== 'string' || !/^[0-9A-Fa-f]{64}$/.test(hex)) throw new Error(`${field} must be a 256-bit hex ID`);
}

function resultOf(response) {
  return response?.result?.meta?.TransactionResult;
}

/** [{ issuer, credentialType }] -> XRPL inner objects, validated and de-duplicated. */
function toCredentialObjects(credentials) {
  if (!Array.isArray(credentials) || credentials.length < 1 || credentials.length > MAX_PREAUTH_CREDENTIALS) {
    throw new Error(`credentials must list 1-${MAX_PREAUTH_CREDENTIALS} { issuer, credentialType }`);
  }
  const seen = new Set();
  return credentials.map(({ issuer, credentialType } = {}) => {
    assertAddress(issuer, 'credential issuer');
    assertCredentialType(credentialType);
    const type = credentialType.toUpperCase();
    const key = `${issuer}:${type}`;
    if (seen.has(key)) throw new Error('credentials must not contain duplicates');
    seen.add(key);
    return { Credential: { Issuer: issuer, CredentialType: type } };
  });
}

/** Unsigned AccountSet enabling Deposit Authorization (asfDepositAuth = 9). */
function buildEnableDepositAuthTx({ account, audit } = {}) {
  assertAddress(account, 'account');
  const tx = attachAuditMemo({
    TransactionType: 'AccountSet',
    Account: account,
    SetFlag: ASF_DEPOSIT_AUTH,
  }, audit && {
    codeHash: audit.codeHash,
    data: audit.data ?? { account, setFlag: 'asfDepositAuth' },
  }, 'account-set');
  xrpl.validate(tx);
  return tx;
}

/**
 * Unsigned DepositPreauth with AuthorizeCredentials (or UnauthorizeCredentials when
 * `unauthorize` is true). Any sender holding ALL listed credentials may then deposit.
 */
function buildDepositPreauthByCredentialTx({ account, credentials, unauthorize = false, audit } = {}) {
  assertAddress(account, 'account');
  const objects = toCredentialObjects(credentials);
  const field = unauthorize ? 'UnauthorizeCredentials' : 'AuthorizeCredentials';
  const tx = attachAuditMemo({
    TransactionType: 'DepositPreauth',
    Account: account,
    [field]: objects,
  }, audit && {
    codeHash: audit.codeHash,
    data: audit.data ?? {
      account,
      action: unauthorize ? 'unauthorize' : 'authorize',
      credentials: objects.map(({ Credential }) => ({
        issuer: Credential.Issuer,
        credentialType: Credential.CredentialType,
      })),
    },
  }, 'deposit-preauth');
  xrpl.validate(tx);
  return tx;
}

async function submitSigned(client, wallet, tx) {
  assertNetworkUrl(client.url);
  if (wallet.address !== tx.Account) throw new Error('signing wallet must be the transaction Account');
  const response = await client.submitAndWait(tx, { wallet, autofill: true });
  const result = resultOf(response);
  if (result !== 'tesSUCCESS') throw new Error(`${tx.TransactionType} failed: ${result}`);
  return response;
}

async function enableDepositAuth(client, wallet, { audit } = {}) {
  assertCredentialsAllowed();
  return submitSigned(client, wallet, buildEnableDepositAuthTx({ account: wallet.address, audit }));
}

async function authorizeCredentialDeposit(client, wallet, { credentials, audit } = {}) {
  assertCredentialsAllowed();
  return submitSigned(client, wallet, buildDepositPreauthByCredentialTx({ account: wallet.address, credentials, audit }));
}

async function unauthorizeCredentialDeposit(client, wallet, { credentials, audit } = {}) {
  assertCredentialsAllowed();
  return submitSigned(client, wallet, buildDepositPreauthByCredentialTx({
    account: wallet.address, credentials, unauthorize: true, audit,
  }));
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

async function ledgerEntryOrNull(client, request) {
  try {
    const response = await client.request({ command: 'ledger_entry', ...request });
    return response.result?.node ?? null;
  } catch (err) {
    if (err?.data?.error === 'entryNotFound') return null;
    throw err;
  }
}

/** Is lsfDepositAuth set on the account in the validated ledger? */
async function isDepositAuthEnabled(client, account) {
  assertAddress(account, 'account');
  const response = await client.request({ command: 'account_info', account, ledger_index: 'validated' });
  const flags = response.result?.account_data?.Flags;
  if (!Number.isSafeInteger(flags)) throw new Error('account_info returned no Flags');
  return (flags & LSF_DEPOSIT_AUTH) === LSF_DEPOSIT_AUTH;
}

/** deposit_authorized on the validated ledger. credentialIds: Credential entry IDs. */
async function checkDepositAuthorized(client, { source, destination, credentialIds } = {}) {
  assertAddress(source, 'source');
  assertAddress(destination, 'destination');
  const request = {
    command: 'deposit_authorized',
    source_account: source,
    destination_account: destination,
    ledger_index: 'validated',
  };
  if (credentialIds !== undefined) {
    if (!Array.isArray(credentialIds) || credentialIds.length === 0) throw new Error('credentialIds must be a non-empty array');
    credentialIds.forEach((id) => assertHash256(id, 'credentialId'));
    request.credentials = credentialIds;
  }
  const response = await client.request(request);
  return {
    authorized: response.result?.deposit_authorized === true,
    ledgerIndex: response.result?.ledger_index ?? null,
    validated: response.result?.validated === true,
  };
}

/**
 * Destination-side requirements for an escrow, read from the validated ledger.
 * xrpl.org: with asfRequireDest set, an EscrowCreate without DestinationTag fails
 * (tecDST_TAG_NEEDED); with DepositAuth set, only the destination itself or a
 * preauthorized account can send the EscrowFinish (tecNO_PERMISSION).
 * https://xrpl.org/docs/concepts/accounts/depositauth
 * https://xrpl.org/docs/tutorials/how-tos/manage-account-settings/require-destination-tags
 * @returns {Promise<{ exists: boolean, requireDestTag: boolean, depositAuth: boolean }>}
 */
async function readDestinationRequirements(client, destination) {
  assertAddress(destination, 'destination');
  let response;
  try {
    response = await client.request({ command: 'account_info', account: destination, ledger_index: 'validated' });
  } catch (err) {
    if (err?.data?.error === 'actNotFound') return { exists: false, requireDestTag: false, depositAuth: false };
    throw err;
  }
  if (response.result?.validated !== true) throw new Error('account_info is not from a validated ledger');
  const flags = response.result?.account_data?.Flags;
  if (!Number.isSafeInteger(flags)) throw new Error('account_info returned no Flags');
  return {
    exists: true,
    requireDestTag: (flags & LSF_REQUIRE_DEST_TAG) === LSF_REQUIRE_DEST_TAG,
    depositAuth: (flags & LSF_DEPOSIT_AUTH) === LSF_DEPOSIT_AUTH,
  };
}

/**
 * Can `finisher` successfully send EscrowFinish for an escrow paying `destination`?
 * Fails closed: an unknown destination, or DepositAuth without a validated
 * deposit_authorized(finisher -> destination), returns allowed: false with a reason.
 * @returns {Promise<{ allowed: boolean, reason: string|null, requireDestTag: boolean,
 *   depositAuth: boolean, finisherAuthorized: boolean }>}
 */
async function checkEscrowFinishAllowed(client, { destination, finisher } = {}) {
  assertAddress(finisher, 'finisher');
  const req = await readDestinationRequirements(client, destination);
  const out = (reason, finisherAuthorized) => ({
    allowed: reason === null,
    reason,
    requireDestTag: req.requireDestTag,
    depositAuth: req.depositAuth,
    finisherAuthorized,
  });
  if (!req.exists) return out('destination_not_found', false);
  if (!req.depositAuth || finisher === destination) return out(null, true);
  const auth = await checkDepositAuthorized(client, { source: finisher, destination });
  if (!auth.validated || !auth.authorized) return out('destination_deposit_auth_blocks_finisher', false);
  return out(null, true);
}

function isCredentialLive(node, closeTime) {
  if (!node || ((node.Flags ?? 0) & LSF_ACCEPTED) !== LSF_ACCEPTED) return false;
  if (node.Expiration === undefined) return true;
  if (!Number.isSafeInteger(node.Expiration)) return false;
  return !(closeTime > node.Expiration);
}

/**
 * Does `account` currently pass the Permissioned Domain's credential gate?
 * Domain and credentials are read from the SAME validated ledger, and expiry is judged
 * against that ledger's close time, mirroring rippled's accountInDomain. Pass issuer and
 * credentialType to require one specific accepted credential; omit both for "any".
 * @returns {Promise<{ allowed: boolean, reason: string, domainId: string, domainOwner: string|null,
 *   ledgerIndex: number, closeTime: number,
 *   matched: { issuer: string, credentialType: string, credentialId: string, expiration: number|null }|null }>}
 *   reasons: domain_owner, credential_valid, domain_not_found, credential_not_in_domain,
 *   credential_missing, credential_not_accepted, credential_expired
 */
async function verifyDomainAndCredentialGate(client, { domainId, account, issuer, credentialType } = {}) {
  assertHash256(domainId, 'domainId');
  assertAddress(account, 'account');
  if ((issuer === undefined) !== (credentialType === undefined)) {
    throw new Error('pass both issuer and credentialType, or neither');
  }
  if (issuer !== undefined) {
    assertAddress(issuer, 'issuer');
    assertCredentialType(credentialType);
  }
  const { ledgerIndex, closeTime } = await validatedLedger(client);
  const base = { domainId: domainId.toUpperCase(), ledgerIndex, closeTime };
  const domain = await ledgerEntryOrNull(client, { permissioned_domain: domainId.toUpperCase(), ledger_index: ledgerIndex });
  if (!domain || domain.LedgerEntryType !== 'PermissionedDomain') {
    return { ...base, allowed: false, reason: 'domain_not_found', domainOwner: null, matched: null };
  }
  const accepted = (domain.AcceptedCredentials || []).map((c) => c.Credential);
  if (accepted.length < 1 || accepted.length > MAX_DOMAIN_CREDENTIALS) throw new Error('PermissionedDomain AcceptedCredentials is malformed');
  const result = (allowed, reason, matched = null) => ({ ...base, allowed, reason, domainOwner: domain.Owner, matched });
  if (domain.Owner === account) return result(true, 'domain_owner');

  const candidates = issuer === undefined
    ? accepted
    : accepted.filter((c) => c.Issuer === issuer && c.CredentialType.toUpperCase() === credentialType.toUpperCase());
  if (candidates.length === 0) return result(false, 'credential_not_in_domain');

  let reason = 'credential_missing';
  for (const c of candidates) {
    const node = await ledgerEntryOrNull(client, {
      credential: { subject: account, issuer: c.Issuer, credential_type: c.CredentialType },
      ledger_index: ledgerIndex,
    });
    if (!node) continue;
    if (isCredentialLive(node, closeTime)) {
      return result(true, 'credential_valid', {
        issuer: c.Issuer,
        credentialType: c.CredentialType.toUpperCase(),
        credentialId: String(node.index).toUpperCase(),
        expiration: node.Expiration ?? null,
      });
    }
    reason = ((node.Flags ?? 0) & LSF_ACCEPTED) !== LSF_ACCEPTED ? 'credential_not_accepted' : 'credential_expired';
  }
  return result(false, reason);
}

module.exports = {
  ASF_DEPOSIT_AUTH,
  LSF_DEPOSIT_AUTH,
  LSF_REQUIRE_DEST_TAG,
  CREDENTIAL_TYPE,
  buildEnableDepositAuthTx,
  buildDepositPreauthByCredentialTx,
  enableDepositAuth,
  authorizeCredentialDeposit,
  unauthorizeCredentialDeposit,
  isDepositAuthEnabled,
  checkDepositAuthorized,
  readDestinationRequirements,
  checkEscrowFinishAllowed,
  isCredentialLive,
  verifyDomainAndCredentialGate,
};
