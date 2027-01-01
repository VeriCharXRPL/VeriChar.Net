'use strict';

const { decodeSignedEscrow } = require('./escrowLedgerWait');

/**
 * One-tap Charity Portal sign-in with Xaman (off-ledger, no transaction, no fee, no XRP needed).
 *
 * Flow (Xaman platform API, server side; the API secret never reaches the browser):
 *   1. POST https://xumm.app/api/v1/platform/payload with a `SignIn` pseudo transaction
 *      whose only content is a Memo holding VeriChar's one-time sign-in text (domain,
 *      nonce, issue and expiry times). The EIN is NOT sent to Xaman.
 *   2. The browser shows the QR code (desktop) or opens the deep link (phone) and listens
 *      on the payload's status websocket. A websocket "signed" message is only a trigger.
 *   3. The server GETs /api/v1/platform/payload/{uuid} with its secret and verifies the
 *      signed blob itself (verifySignedSignIn below). Only then is a session created.
 *
 * Checked against the official docs (Dec 2026):
 * - SignIn is a Xaman pseudo transaction type: signature only, never submitted to the
 *   ledger. https://docs.xaman.dev/concepts/special-transaction-types/signin
 * - Backend calls use the x-api-key / x-api-secret headers; never call the API from a
 *   browser. https://docs.xaman.dev/concepts/authorization
 * - Do not trust a websocket `signed: true`; GET the payload. Polling is rate limited.
 *   https://docs.xaman.dev/concepts/payloads-sign-requests/status-updates/websocket
 * - Verify `response.hex` with any native XRPL signature check (Xaman suggests
 *   verify-xrpl-signature, which decodes with the binary codec and checks with
 *   ripple-keypairs). We use xrpl.js `decode` + `verifySignature`, the same method,
 *   with no new dependency. A real Xaman SignIn blob carries SigningPubKey, TxnSignature,
 *   Account, and Memos, and no TransactionType field; xrpl.js decodes and verifies it.
 * - Off-ledger signatures need only the key pair: an address is derived from the public
 *   key, and an account exists on the ledger only after it is funded.
 *   https://xrpl.org/docs/concepts/accounts/addresses , https://xrpl.org/docs/concepts/accounts
 *
 * Honest limits: the proof is the account's master key pair (same as walletProof.js);
 * accounts that sign only with a regular key or a signer list cannot sign in this way.
 */

const { NETWORK_CONFIG } = require('./config');
const { formatXamanReturnUrl } = require('./mobileReturn');
const { createHash } = require('node:crypto');
const xrpl = require('xrpl');

const XAMAN_ENDPOINT = 'https://xumm.app';
const XAMAN_SIGN_HOSTS = Object.freeze(['xumm.app', 'xaman.app']);
const SIGNIN_HEADER = 'VeriChar Charity Portal sign-in v1';
const SIGNIN_MEMO_TYPE = 'verichar/signin';
const SIGNIN_TTL_SECONDS = 600;
const PAYLOAD_EXPIRE_MINUTES = 5;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const NONCE_RE = /^[0-9a-f]{64}$/;
const DOMAIN_RE = /^[a-z0-9.-]{1,253}$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

class XamanError extends Error {
  constructor(code, status = 502) {
    super(code);
    this.name = 'XamanError';
    this.code = code;
    this.status = status;
  }
}

const hex = (text) => Buffer.from(text, 'utf8').toString('hex').toUpperCase();
const sha256Hex = (text) => createHash('sha256').update(text, 'utf8').digest('hex');

/** API key and secret, both UUIDs issued by the Xaman Developer Console, or null. */
function readXamanConfig(env = process.env) {
  const apiKey = (env.XAMAN_API_KEY || '').trim();
  const apiSecret = (env.XAMAN_API_SECRET || '').trim();
  if (!apiKey && !apiSecret) return null;
  if (!UUID_RE.test(apiKey) || !UUID_RE.test(apiSecret)) {
    throw new Error('XAMAN_API_KEY and XAMAN_API_SECRET must both be set to the UUIDs from the Xaman Developer Console.');
  }
  return { apiKey, apiSecret };
}

/** The exact text placed in the SignIn memo. No EIN, name, or contact data. */
function signInMessage({ domain, nonce, issuedAt, expiresAt }) {
  if (typeof domain !== 'string' || !DOMAIN_RE.test(domain)) throw new Error('invalid domain');
  if (typeof nonce !== 'string' || !NONCE_RE.test(nonce)) throw new Error('invalid nonce');
  for (const value of [issuedAt, expiresAt]) {
    if (typeof value !== 'string' || !ISO_RE.test(value)) throw new Error('invalid timestamp');
  }
  return [
    SIGNIN_HEADER,
    `domain: ${domain}`,
    `nonce: ${nonce}`,
    `issuedAt: ${issuedAt}`,
    `expiresAt: ${expiresAt}`,
    'This signature only proves you control this account. It sends nothing and costs nothing.',
  ].join('\n');
}

function signInMessageHash(message) {
  return sha256Hex(message);
}

const DEFAULT_INSTRUCTION = 'Sign in to the VeriChar Charity Portal. This sends no XRP and costs nothing.';
const MEMO_TYPE_RE = /^verichar\/[a-z-]{1,32}$/;

/**
 * Body for POST /api/v1/platform/payload. The same off-ledger SignIn pseudo transaction
 * also carries signed statements (memoType verichar/statement): a delivery confirmation
 * or dispute, or a vendor's proof-of-delivery statement. It is never submitted.
 */
function signInPayloadBody({ message, returnUrl, instruction = DEFAULT_INSTRUCTION, memoType = SIGNIN_MEMO_TYPE }) {
  if (typeof memoType !== 'string' || !MEMO_TYPE_RE.test(memoType)) throw new Error('invalid memo type');
  if (typeof instruction !== 'string' || instruction.length < 1 || instruction.length > 280) throw new Error('invalid instruction');
  const body = {
    txjson: {
      TransactionType: 'SignIn',
      Memos: [{ Memo: { MemoType: hex(memoType), MemoFormat: hex('text/plain'), MemoData: hex(message) } }],
    },
    // Off-ledger SignIn (submit: false) is never submitted to the ledger. Do not set force_network here:
    // per Xaman's networks docs, force_network is for on-ledger transactions (donorGifts.js, donationRails.js);
    // forcing a Testnet node on off-ledger SignIn causes Xaman's "offline, unable to connect to network node" error.
    options: { submit: false, expire: PAYLOAD_EXPIRE_MINUTES },
    custom_meta: { instruction },
  };
  const formattedReturnUrl = formatXamanReturnUrl(returnUrl);
  if (formattedReturnUrl) body.options.return_url = formattedReturnUrl;
  return body;
}

/**
 * Minimal client for the Xaman platform REST API (the same endpoints the official xumm-sdk
 * calls). Responses are validated before use.
 */
function createXamanClient({ apiKey, apiSecret, fetchImpl = fetch, endpoint = XAMAN_ENDPOINT, timeoutMs = 8000 }) {
  async function call(method, path, body) {
    let response;
    try {
      response = await fetchImpl(`${endpoint}/api/v1/platform/${path}`, {
        method,
        headers: { 'content-type': 'application/json', 'x-api-key': apiKey, 'x-api-secret': apiSecret },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch {
      throw new XamanError('xaman_unreachable', 503);
    }
    if (response.status === 429) throw new XamanError('xaman_rate_limited', 503);
    let json = null;
    try { json = await response.json(); } catch { json = null; }
    if (!response.ok || !json || typeof json !== 'object' || json.error) {
      const err = new XamanError(response.status === 401 || response.status === 403 ? 'xaman_auth_failed' : 'xaman_error', 503);
      err.httpStatus = response.status;
      throw err;
    }
    return json;
  }

  const client = {
    async createSignIn({ message, returnUrl, instruction, memoType }) {
      return client.createPayload(signInPayloadBody({ message, returnUrl, instruction, memoType }));
    },
    /** Any prepared payload body (stage 5: a donor's EscrowCreate or EscrowCancel). */
    async createPayload(body) {
      const json = await call('POST', 'payload', body);
      const uuid = json.uuid;
      const always = json.next && json.next.always;
      const qr = json.refs && json.refs.qr_png;
      const ws = json.refs && json.refs.websocket_status;
      if (typeof uuid !== 'string' || !UUID_RE.test(uuid)) throw new XamanError('xaman_bad_response');
      for (const [value, protocols] of [[always, ['https:']], [qr, ['https:']], [ws, ['wss:']]]) {
        let url;
        try { url = new URL(value); } catch { throw new XamanError('xaman_bad_response'); }
        if (!protocols.includes(url.protocol) || !XAMAN_SIGN_HOSTS.includes(url.hostname)) throw new XamanError('xaman_bad_response');
      }
      return { uuid: uuid.toLowerCase(), signUrl: always, qrUrl: qr, websocketUrl: ws };
    },
    async getPayload(uuid) {
      if (!UUID_RE.test(uuid)) throw new XamanError('xaman_bad_request', 400);
      return call('GET', `payload/${uuid}`);
    },
    async cancelPayload(uuid) {
      if (!UUID_RE.test(uuid)) return null;
      try { return await call('DELETE', `payload/${uuid}`); } catch { return null; }
    },
  };
  return client;
}

/**
 * Decide what a fetched payload means. Pure and strict.
 * @returns {{ state: 'pending'|'rejected'|'expired'|'signed'|'invalid', address?: string,
 *   reason?: string, publicKeyHash?: string }}
 */
function isPayloadExpired(meta, { expiresAtMs = null, nowMs = Date.now() } = {}) {
  if (meta.expired !== true) return false;
  // Xaman expiry is "open before", not "resolve before": an opened payload can still be signed
  // after Xaman's open window, up until VeriChar's own request TTL expires.
  if (meta.app_opened !== true) return true;
  return Number.isFinite(expiresAtMs) && Number.isFinite(nowMs) && nowMs >= expiresAtMs;
}

function verifySignedSignIn(payload, { payloadUuid, message, expiresAtMs = null, nowMs = Date.now() }) {
  const invalid = (reason) => ({ state: 'invalid', reason });
  if (!payload || typeof payload !== 'object' || !payload.meta || !payload.payload) return invalid('malformed_payload');
  const { meta } = payload;
  if (meta.exists !== true || String(meta.uuid || '').toLowerCase() !== payloadUuid) return invalid('payload_mismatch');
  if (payload.payload.tx_type !== 'SignIn') return invalid('not_signin');
  if (meta.cancelled === true) return { state: 'rejected' };
  // payloadResolved: Xaman refuses to show a resolved (signed or rejected) request again
  // ("This payload has already been signed or rejected"), so the app must not reopen it.
  if (meta.resolved !== true) return { state: isPayloadExpired(meta, { expiresAtMs, nowMs }) ? 'expired' : 'pending', payloadResolved: false };
  if (meta.signed !== true) return { state: 'rejected' };

  const responseBody = payload.response || {};
  // Signed, but the signed blob is not in the payload yet. Treat as still waiting,
  // never as a decline: a phone return can arrive in that gap.
  if (responseBody.hex == null || responseBody.hex === '') return { state: 'pending', payloadResolved: true };
  const checked = verifySignedMemoBlob(responseBody.hex, { message, payloadUuid });
  if (!checked.valid) return invalid(checked.reason);
  if (responseBody.account && responseBody.account !== checked.address) return invalid('account_mismatch');
  return { state: 'signed', address: checked.address, publicKeyHash: checked.publicKeyHash };
}

/**
 * Verify a signed SignIn blob on its own (also used later to re-check a stored
 * signature): the blob decodes, carries a valid single signature, the public key
 * derives to Account (master key), and its only memo is exactly `message`.
 * @returns {{ valid: boolean, reason: string|null, address?: string, publicKey?: string,
 *   signature?: string, publicKeyHash?: string }}
 */
const XAMAN_SIGNIN_MEMO_TYPE = hex('xaman-signin');

function isXamanSignInMemo(memo, payloadUuid) {
  if (!memo || typeof memo !== 'object') return false;
  if (typeof payloadUuid !== 'string' || !UUID_RE.test(payloadUuid.toLowerCase())) return false;
  if (String(memo.MemoType || '').toUpperCase() !== XAMAN_SIGNIN_MEMO_TYPE) return false;
  const raw = String(memo.MemoData || '');
  if (!/^[0-9A-F]+$/i.test(raw) || raw.length % 2 !== 0) return false;
  const decoded = Buffer.from(raw, 'hex').toString('utf8').toLowerCase();
  if (!UUID_RE.test(decoded)) return false;
  return decoded === payloadUuid.toLowerCase();
}

function verifySignedMemoBlob(blob, { message, address, payloadUuid } = {}) {
  const invalid = (reason) => ({ valid: false, reason });
  if (typeof message !== 'string' || message.length === 0) return invalid('missing_message');
  if (typeof blob !== 'string' || !/^([0-9A-F]{2}){40,4096}$/i.test(blob)) return invalid('missing_signature');
  let tx;
  try {
    tx = xrpl.decode(blob);
  } catch {
    return invalid('undecodable_signature');
  }
  // A SignIn pseudo transaction is never a real ledger transaction.
  if (tx.TransactionType !== undefined && tx.TransactionType !== 'SignIn') return invalid('not_signin');
  if (typeof tx.SigningPubKey !== 'string' || !/^(02|03|ED)[0-9A-F]{64}$/i.test(tx.SigningPubKey) || typeof tx.TxnSignature !== 'string') {
    return invalid('missing_signature');
  }
  if (tx.Signers !== undefined) return invalid('multisign_not_supported');
  let signatureValid = false;
  try {
    signatureValid = xrpl.verifySignature(blob) === true;
  } catch {
    signatureValid = false;
  }
  if (!signatureValid) return invalid('bad_signature');

  // Master key only: the public key must derive to the account that signed.
  const derived = xrpl.deriveAddress(tx.SigningPubKey.toUpperCase());
  if (tx.Account !== derived) return invalid('not_master_key');
  if (address !== undefined && address !== derived) return invalid('signer_mismatch');

  // The signed memo must carry VeriChar's exact text (binds every field in it).
  // Xaman automatically appends one 'xaman-signin' memo carrying the payload UUID
  // on SignIn pseudo transactions; allow that memo only, never arbitrary extra memos.
  const memos = Array.isArray(tx.Memos) ? tx.Memos : [];
  if (memos.length < 1 || memos.length > 2 || memos.some((m) => !m || !m.Memo)) return invalid('challenge_mismatch');
  const expectedData = hex(message);
  const isChallenge = (memo) => String(memo.MemoType || '').toUpperCase() !== XAMAN_SIGNIN_MEMO_TYPE
    && String(memo.MemoData || '').toUpperCase() === expectedData;
  const isXaman = (memo) => !Object.prototype.hasOwnProperty.call(memo, 'MemoFormat') && isXamanSignInMemo(memo, payloadUuid);
  // One legacy challenge memo, or exactly one challenge memo and one bound xaman-signin memo in either order.
  if (memos.length === 1) {
    if (!isChallenge(memos[0].Memo)) return invalid('challenge_mismatch');
  } else {
    const [a, b] = [memos[0].Memo, memos[1].Memo];
    if (!((isChallenge(a) && isXaman(b)) || (isXaman(a) && isChallenge(b)))) return invalid('challenge_mismatch');
  }

  return {
    valid: true,
    reason: null,
    address: derived,
    publicKey: tx.SigningPubKey.toUpperCase(),
    signature: tx.TxnSignature.toUpperCase(),
    publicKeyHash: createHash('sha256').update(Buffer.from(tx.SigningPubKey, 'hex')).digest('hex'),
  };
}

const TX_HASH_RE = /^[0-9A-F]{64}$/i;

/**
 * Decide what a fetched on-ledger Xaman transaction payload (e.g. EscrowCreate) means.
 * Checks cancellation, expiry (preserving opened-request grace until server TTL),
 * network mismatch (dispatched_nodetype), expected signer account, and XRPL dispatch result.
 */
function verifySignedTxPayload(payload, {
  payloadUuid,
  txType = 'EscrowCreate',
  expectedAccount = null,
  expectedNetwork = NETWORK_CONFIG.xamanNetwork,
  expiresAtMs = null,
  nowMs = Date.now(),
}) {
  const meta = payload && payload.meta;
  if (!meta || meta.exists !== true || String(meta.uuid || '').toLowerCase() !== String(payloadUuid || '').toLowerCase()
    || !payload.payload || payload.payload.tx_type !== txType) {
    return { error: 'xaman_payload_mismatch', status: 409 };
  }
  if (meta.cancelled === true) return { state: 'declined' };
  if (meta.resolved !== true) {
    return { state: isPayloadExpired(meta, { expiresAtMs, nowMs }) ? 'expired' : 'waiting_for_signature', payloadResolved: false };
  }
  if (meta.signed !== true) return { state: 'declined' };
  const resp = payload.response || {};
  const dispatchedNet = typeof resp.dispatched_nodetype === 'string' ? resp.dispatched_nodetype.trim().toUpperCase() : '';
  const wantNet = String(expectedNetwork || '').trim().toUpperCase();
  if (dispatchedNet && wantNet && dispatchedNet !== wantNet) {
    return { state: 'wrong_network', dispatchedNetwork: dispatchedNet };
  }
  if (expectedAccount && typeof resp.account === 'string' && resp.account && resp.account !== expectedAccount) {
    return { state: 'wrong_account', account: resp.account };
  }
  const txid = typeof resp.txid === 'string' && TX_HASH_RE.test(resp.txid) ? resp.txid.toUpperCase() : null;
  const dispatchedResult = typeof resp.dispatched_result === 'string' ? resp.dispatched_result.trim() : '';
  if (dispatchedResult && dispatchedResult !== 'tesSUCCESS' && !dispatchedResult.startsWith('ter')) {
    return { state: 'tx_failed', txResult: dispatchedResult, hash: txid };
  }
  const lastLedgerSequence = lastLedgerSequenceFromHex(resp.hex);
  const deadline = lastLedgerSequence === null ? {} : { lastLedgerSequence };
  const signed = lastLedgerSequence === null ? decodeSignedEscrow(resp.hex) : null;
  const signedTx = signed && signed.lastLedgerSequence == null ? { signedTx: signed } : {};
  if (!txid) return { state: 'waiting_for_ledger', payloadResolved: true, ...deadline, ...signedTx };
  return { hash: txid, ...deadline, ...signedTx };
}

/**
 * LastLedgerSequence of the signed transaction Xaman returned (response.hex), or null when the
 * blob is missing, does not decode, or carries none. After that ledger is validated, a
 * transaction that is not in a validated ledger can never be included.
 */
function lastLedgerSequenceFromHex(hex) {
  if (typeof hex !== 'string' || hex.length < 2 || hex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(hex)) return null;
  try {
    const n = xrpl.decode(hex).LastLedgerSequence;
    return Number.isInteger(n) && n > 0 ? n : null;
  } catch {
    return null;
  }
}

module.exports = {
  XAMAN_ENDPOINT,
  SIGNIN_TTL_SECONDS,
  PAYLOAD_EXPIRE_MINUTES,
  XamanError,
  readXamanConfig,
  signInMessage,
  signInMessageHash,
  signInPayloadBody,
  createXamanClient,
  verifySignedSignIn,
  verifySignedMemoBlob,
  verifySignedTxPayload,
  lastLedgerSequenceFromHex,
};
