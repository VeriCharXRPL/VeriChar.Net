'use strict';

/**
 * Non-custodial, multi-denomination donation rails (XRPL Testnet only).
 *
 * The donor's own wallet is the only place value ever sits before the ledger
 * locks it in a conditional escrow. VeriChar builds unsigned templates and
 * read-only quotes. It never holds a seed, key, fulfillment, fiat, or crypto,
 * never signs, and never submits.
 *
 *   on-ramp (card / bank / BTC / ETH / SOL / USDC) -> donor's own XRPL wallet
 *   -> XRPL cross-currency Payment through XRP (paths from ripple_path_find)
 *   -> donor-signed conditional EscrowCreate (XRP) -> verified vendor
 *
 * xrpl.org references used here:
 * - Auto-bridging: https://xrpl.org/docs/concepts/tokens/decentralized-exchange/autobridging
 *   "Auto-bridging happens automatically on any OfferCreate transaction. Payment
 *   transactions do not use auto-bridging by default, but path-finding can find
 *   paths that have the same effect." So a cross-currency Payment bridges through
 *   XRP only when its Paths (from path finding) route through the XRP order books.
 * - Paths: https://xrpl.org/docs/concepts/tokens/fungible-tokens/paths
 * - ripple_path_find: https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/path-and-order-book-methods/ripple_path_find
 *   (send_max cannot be combined with source_currencies; at most 18 source
 *   currencies; compare results from more than one server; results go stale).
 * - path_find (subscription form): https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/path-and-order-book-methods/path_find
 * - Payment (SendMax, DeliverMin, Paths, tfPartialPayment, delivered_amount):
 *   https://xrpl.org/docs/references/protocol/transactions/types/payment
 *   https://xrpl.org/docs/concepts/payment-types/partial-payments
 * - EscrowCreate: https://xrpl.org/docs/references/protocol/transactions/types/escrowcreate
 * - Escrow + TokenEscrow (XLS-85): https://xrpl.org/docs/concepts/payment-types/escrow
 *   https://xrpl.org/resources/known-amendments (TokenEscrow: Enabled 2026-02-12)
 * - NetworkID must be omitted on networks with ID 1024 or less (Mainnet 0, Testnet 1):
 *   https://xrpl.org/docs/references/protocol/transactions/common-fields
 *
 * Partner references (adapter targets only, no partnership claimed):
 * - Xaman payloads: https://docs.xaman.dev/js-ts-sdk/sdk-syntax/xumm.payload/create
 *   https://xumm.readme.io/reference/post-payload
 *   https://docs.xaman.dev/concepts/payloads-sign-requests/networks
 * - MoonPay widget: https://dev.moonpay.com/widget/on-ramp/customization/parameters
 *   https://dev.moonpay.com/widget/on-ramp/customization/url-signing
 *   https://dev.moonpay.com/widget/sandbox-testing (sandbox lists XRP Ledger Testnet)
 * - Coinbase Onramp: https://docs.cdp.coinbase.com/onramp/reference
 * - Ripple Payments (formerly ODL): https://docs.ripple.com/products/payments-odl/introduction/concepts/using-on-demand-liquidity
 */

const { NETWORK, NETWORK_CONFIG } = require('./config');
const { formatXamanReturnUrl } = require('./mobileReturn');
const { DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS, assertCancelAfterWithinCredentialExpiration } = require('./credentialLifecycle');
const xrpl = require('xrpl');
const { isPreimageSha256Condition } = require('./condition');
const { assertNoSecretKeys, attachAuditMemo } = require('./auditMemo');
const { toXrplTime } = require('./xrplEpoch');

const TF_PARTIAL_PAYMENT = 0x00020000;
const MAX_SOURCE_CURRENCIES = 18;
const MAX_SLIPPAGE_BPS = 500; // 5%: anything wider is not a "conservative" bound
const DEFAULT_SLIPPAGE_BPS = 50; // 0.5%
const MAX_ESCROW_DROPS = 100000000000000000n; // xrpl.org: XRP max is 10^17 drops
// xrpl.org (Escrow): a far-future CancelAfter locks the donor's XRP that long. 365 days is
// the Testnet policy ceiling; the Mainnet value is to be confirmed with counsel.
const MAX_CANCEL_AFTER_SECONDS = 365 * 24 * 60 * 60;
const XAMAN_PAYLOAD_ENDPOINT = 'https://xumm.app/api/v1/platform/payload';
const XAMAN_IDENTIFIER_RE = /^[A-Za-z0-9._:-]{1,40}$/;

// Seeds, keys, preimages, fulfillments (auditMemo.js) plus wallet-recovery and API secrets.
const EXTRA_SECRET_KEYS = new Set([
  'mnemonic',
  'secret_numbers',
  'secretnumbers',
  'passphrase',
  'api_secret',
  'apisecret',
  'xaman_api_secret',
  'moonpay_secret_key',
  'cdp_api_key_secret',
]);

class DonationRailError extends Error {
  constructor(code, message) {
    super(message || code);
    this.name = 'DonationRailError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new DonationRailError(code, message);
}

/** Fail closed on any secret-looking field, anywhere in the object. */
function assertNoDonorSecrets(value, path = 'body') {
  try {
    assertNoSecretKeys(value, path);
  } catch {
    fail('secret_fields_not_accepted');
  }
  const walk = (node) => {
    if (node === null || typeof node !== 'object') return;
    if (Array.isArray(node)) { node.forEach(walk); return; }
    for (const key of Object.keys(node)) {
      if (EXTRA_SECRET_KEYS.has(key.toLowerCase())) fail('secret_fields_not_accepted');
      walk(node[key]);
    }
  };
  walk(value);
}

function isClassic(address) {
  return typeof address === 'string' && xrpl.isValidClassicAddress(address);
}

function parseControlledAddresses(value = process.env.VERICHAR_CONTROLLED_ADDRESSES_JSON || '[]') {
  let list;
  try {
    list = JSON.parse(value);
  } catch {
    throw new Error('SECURITY: VERICHAR_CONTROLLED_ADDRESSES_JSON must be valid JSON.');
  }
  if (!Array.isArray(list) || list.some((a) => !isClassic(a))) {
    throw new Error('SECURITY: VERICHAR_CONTROLLED_ADDRESSES_JSON must be an array of classic XRPL addresses.');
  }
  return new Set(list);
}

// ---------------------------------------------------------------------------
// Decimal helpers (exact, BigInt based). XRPL token amounts carry at most 15
// significant digits; XRP amounts are integer drops.
// ---------------------------------------------------------------------------

function parseDecimal(text) {
  const match = /^(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(String(text));
  if (!match) fail('invalid_amount');
  const fraction = match[2] || '';
  const exponent = Number(match[3] || 0) - fraction.length;
  return { mantissa: BigInt(match[1] + fraction), exponent };
}

function formatDecimal({ mantissa, exponent }) {
  if (mantissa === 0n) return '0';
  let digits = mantissa.toString();
  if (exponent >= 0) return digits + '0'.repeat(exponent);
  const places = -exponent;
  if (digits.length <= places) digits = '0'.repeat(places - digits.length + 1) + digits;
  const whole = digits.slice(0, digits.length - places);
  const frac = digits.slice(digits.length - places).replace(/0+$/, '');
  return frac ? `${whole}.${frac}` : whole;
}

function divRound(numerator, denominator, roundUp) {
  const q = numerator / denominator;
  return (roundUp && q * denominator !== numerator) ? q + 1n : q;
}

/** value * factorNum / factorDen, rounded toward the donor-safe side, 15 significant digits. */
function scaleTokenValue(text, factorNum, factorDen, roundUp) {
  const { mantissa, exponent } = parseDecimal(text);
  // Work at 18 extra decimal places, then trim to 15 significant digits.
  const SCALE = 18;
  let scaled = divRound(mantissa * factorNum * 10n ** BigInt(SCALE), factorDen, roundUp);
  let exp = exponent - SCALE;
  const digits = scaled.toString().length;
  if (digits > 15) {
    const drop = 10n ** BigInt(digits - 15);
    scaled = divRound(scaled, drop, roundUp);
    exp += digits - 15;
  }
  return formatDecimal({ mantissa: scaled, exponent: exp });
}

function scaleDrops(drops, factorNum, factorDen, roundUp) {
  if (!/^\d+$/.test(String(drops))) fail('invalid_amount');
  return divRound(BigInt(drops) * factorNum, factorDen, roundUp).toString();
}

function normalizeSlippage(slippageBps = DEFAULT_SLIPPAGE_BPS) {
  if (!Number.isInteger(slippageBps) || slippageBps < 0 || slippageBps > MAX_SLIPPAGE_BPS) {
    fail('invalid_slippage', `slippageBps must be an integer from 0 to ${MAX_SLIPPAGE_BPS}`);
  }
  return BigInt(slippageBps);
}

// ---------------------------------------------------------------------------
// Currency amounts
// ---------------------------------------------------------------------------

function isCurrencyCode(code) {
  return typeof code === 'string'
    && ((/^[A-Za-z0-9?!@#$%^&*<>(){}[\]|]{3}$/.test(code) && code.toUpperCase() !== 'XRP')
      || (/^[0-9A-Fa-f]{40}$/.test(code) && !/^00/.test(code)));
}

/** XRP as a drops string, or a token { currency, issuer, value }. */
function normalizeAmount(amount, field) {
  if (typeof amount === 'string') {
    if (!/^\d+$/.test(amount) || BigInt(amount) <= 0n || BigInt(amount) > MAX_ESCROW_DROPS) {
      fail('invalid_amount', `${field} XRP must be a positive integer string of drops`);
    }
    return amount;
  }
  if (!amount || typeof amount !== 'object' || Array.isArray(amount)) fail('invalid_amount', `${field} is required`);
  const { currency, issuer, value } = amount;
  if (!isCurrencyCode(currency)) fail('invalid_currency', `${field}.currency must be a 3-character code (not XRP) or 40 hex`);
  if (!isClassic(issuer)) fail('invalid_issuer', `${field}.issuer must be a classic XRPL address`);
  if (typeof value !== 'string' || !/^\d+(\.\d+)?$/.test(value) || /^0+(\.0+)?$/.test(value)) {
    fail('invalid_amount', `${field}.value must be a positive decimal string`);
  }
  if (value.replace('.', '').replace(/^0+/, '').replace(/0+$/, '').length > 15) {
    fail('invalid_amount', `${field}.value has more than 15 significant digits`);
  }
  return { currency, issuer, value };
}

function sameAsset(a, b) {
  if (typeof a === 'string' || typeof b === 'string') return typeof a === typeof b;
  return a.currency === b.currency && a.issuer === b.issuer;
}

// ---------------------------------------------------------------------------
// 1) Xaman unsigned conditional EscrowCreate payload
// ---------------------------------------------------------------------------

const ESCROW_INPUT_FIELDS = new Set([
  'account', 'destination', 'destinationTag', 'amountDrops', 'condition', 'cancelAfter',
  'finishAfter', 'memo', 'identifier', 'instruction', 'returnUrl', 'expireMinutes', 'nowMs',
  'controlledAddresses', 'destinationRequirements', 'recipientCredentialExpiration', 'recipientCredentialAccepted', 'credentialExpiryBufferSeconds', 'enforceMinShippableWindow',
]);

/**
 * Build a Xaman (formerly Xumm) sign request for a donor's own conditional XRP escrow.
 * The donor reviews and signs in their own Xaman app; Xaman submits it (options.submit).
 * VeriChar never sees a seed or key and never signs or submits.
 *
 * @param {object} p
 * @param {string} p.account - donor's classic address (escrow owner; Xaman must sign with it)
 * @param {string} p.destination - verified vendor's classic address
 * @param {string} p.amountDrops - XRP in drops (TokenEscrow is not used by this builder)
 * @param {string} p.condition - PREIMAGE-SHA-256 condition hex
 * @param {number} p.cancelAfter - Ripple-epoch seconds; mandatory (unfulfilled gifts return)
 * @param {number} [p.finishAfter] - Ripple-epoch seconds; must be before cancelAfter
 * @param {{codeHash: string, data?: object}} [p.memo] - optional hash-only verichar/escrow-create memo
 * @param {{requireDestTag: boolean}} [p.destinationRequirements] - validated-ledger flags of the destination
 */
function buildXamanEscrowPayload(p = {}) {
  if (!p || typeof p !== 'object' || Array.isArray(p)) fail('invalid_body');
  assertNoDonorSecrets(p, 'params');
  for (const key of Object.keys(p)) {
    if (!ESCROW_INPUT_FIELDS.has(key)) fail('unknown_field', `unsupported field ${key}`);
  }
  const {
    account, destination, destinationTag, amountDrops, condition, cancelAfter, finishAfter,
    memo, identifier, instruction, returnUrl, expireMinutes = 10, nowMs = Date.now(),
  } = p;

  if (!isClassic(account)) fail('invalid_account', 'account must be the donor classic XRPL address');
  if (!isClassic(destination)) fail('invalid_destination', 'destination must be the vendor classic XRPL address');
  if (account === destination) fail('invalid_destination', 'destination must differ from the donor account');
  const controlled = p.controlledAddresses || parseControlledAddresses();
  if (controlled.has(account) || controlled.has(destination)) {
    fail('custodial_address_rejected', 'VeriChar-controlled addresses can never own or receive a donor escrow');
  }
  if (typeof amountDrops !== 'string') fail('invalid_amount', 'amountDrops must be a string of XRP drops');
  normalizeAmount(amountDrops, 'amountDrops');
  if (!isPreimageSha256Condition(condition)) fail('invalid_condition', 'condition must be a canonical PREIMAGE-SHA-256 condition');

  const nowRipple = toXrplTime(nowMs);
  if (!Number.isInteger(cancelAfter) || cancelAfter <= nowRipple) {
    fail('invalid_cancel_after', 'cancelAfter is mandatory and must be in the future (Ripple epoch seconds)');
  }
  if (cancelAfter > nowRipple + MAX_CANCEL_AFTER_SECONDS) {
    fail('invalid_cancel_after', `cancelAfter must be at most ${MAX_CANCEL_AFTER_SECONDS / 86400} days from now`);
  }
  if (
    (p.recipientCredentialExpiration !== undefined && p.recipientCredentialExpiration !== null)
    || p.recipientCredentialAccepted !== undefined
    || p.enforceMinShippableWindow === true
  ) {
    try {
      assertCancelAfterWithinCredentialExpiration({
        cancelAfter,
        credentialExpiration: p.recipientCredentialExpiration ?? null,
        credentialAccepted: p.recipientCredentialAccepted,
        bufferSeconds: p.credentialExpiryBufferSeconds ?? DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS,
        nowRipple,
        enforceMinShippableWindow: p.enforceMinShippableWindow !== false,
      });
    } catch (err) {
      fail(err.code || 'cancel_after_exceeds_credential_expiration', err.message);
    }
  }
  if (finishAfter !== undefined && (!Number.isInteger(finishAfter) || finishAfter >= cancelAfter || finishAfter <= nowRipple)) {
    fail('invalid_finish_after', 'finishAfter must be an integer in the future and before cancelAfter');
  }
  // Every gift carries a DestinationTag (UInt32, 1..4294967295): it names the need the gift
  // is for. Tag 0 is refused because many wallets treat 0 as "no tag".
  // https://xrpl.org/docs/concepts/transactions/source-and-destination-tags
  if (!Number.isInteger(destinationTag) || destinationTag < 1 || destinationTag > 0xFFFFFFFF) {
    fail('invalid_destination_tag', 'destinationTag is mandatory: an integer from 1 to 4294967295');
  }
  // X-4: when the destination's on-ledger flags are known (depositGating.readDestinationRequirements),
  // refuse an EscrowCreate that would fail with tecDST_TAG_NEEDED.
  const destReq = p.destinationRequirements;
  if (destReq !== undefined) {
    if (!destReq || typeof destReq !== 'object' || typeof destReq.requireDestTag !== 'boolean') {
      fail('invalid_destination_requirements');
    }
    if (destReq.requireDestTag && destinationTag === undefined) {
      fail('destination_tag_required', 'the destination requires a DestinationTag (asfRequireDest)');
    }
  }
  if (!Number.isInteger(expireMinutes) || expireMinutes < 1 || expireMinutes > 60) fail('invalid_expire');
  if (identifier !== undefined && (typeof identifier !== 'string' || !XAMAN_IDENTIFIER_RE.test(identifier))) {
    fail('invalid_identifier', 'identifier must be 1-40 URL-safe characters (no personal data)');
  }
  if (instruction !== undefined && (typeof instruction !== 'string' || instruction.length > 280)) fail('invalid_instruction');
  if (returnUrl !== undefined) {
    let parsed;
    try { parsed = new URL(returnUrl); } catch { fail('invalid_return_url'); }
    if (parsed.protocol !== 'https:' || parsed.username || parsed.password) fail('invalid_return_url');
  }

  let txjson = {
    TransactionType: 'EscrowCreate',
    Account: account,
    Destination: destination,
    Amount: amountDrops,
    Condition: condition.toUpperCase(),
    CancelAfter: cancelAfter,
  };
  if (finishAfter !== undefined) txjson.FinishAfter = finishAfter;
  txjson.DestinationTag = destinationTag;
  if (memo !== undefined) {
    if (!memo || typeof memo !== 'object') fail('invalid_memo');
    try {
      txjson = attachAuditMemo(txjson, {
        codeHash: memo.codeHash,
        data: memo.data ?? { amountDrops, cancelAfter, condition: txjson.Condition, destination },
      }, 'escrow-create');
    } catch {
      fail('invalid_memo', 'memo must be { codeHash, data } with hashes only and fit in 1 KB');
    }
  }
  // NetworkID is omitted on purpose: xrpl.org says it must not be set on networks
  // with ID <= 1024 (Testnet is 1). Xaman's force_network pins the network instead.
  try {
    xrpl.validate({ ...txjson });
  } catch (error) {
    fail('invalid_transaction', `xrpl.js rejected the EscrowCreate: ${error.message}`);
  }

  const payload = {
    txjson,
    options: {
      submit: true,
      expire: expireMinutes,
      force_network: NETWORK_CONFIG.xamanNetwork,
      ...(returnUrl ? { return_url: formatXamanReturnUrl(returnUrl) } : {}),
    },
    custom_meta: {
      ...(identifier ? { identifier } : {}),
      instruction: instruction || 'Review and sign this XRPL Testnet conditional escrow from your own wallet. '
        + 'Funds go to the named vendor only when delivery is verified, or return to you after CancelAfter.',
      blob: {
        verichar: {
          network: NETWORK,
          kind: 'conditional_escrow_create',
          signed_by_verichar: false,
          custody: 'none',
        },
      },
    },
  };
  return payload;
}

// ---------------------------------------------------------------------------
// 2) XRPL native path finding through XRP
// ---------------------------------------------------------------------------

/**
 * Build a ripple_path_find request (WebSocket shape plus JSON-RPC shape).
 * Typical use: donor converts an XRPL token they hold (RLUSD, USD, EUR...) into XRP
 * in their OWN wallet (destination = source = donor) before signing an XRP escrow.
 *
 * @param {object} p
 * @param {string} p.sourceAccount - donor
 * @param {string} [p.destinationAccount] - defaults to the donor (self-conversion)
 * @param {string|object} p.destinationAmount - XRP drops string or token amount
 * @param {Array<{currency: string, issuer?: string}>} [p.sourceCurrencies]
 * @param {string|object} [p.sendMax] - cannot be combined with sourceCurrencies
 */
function buildPathFindRequest(p = {}) {
  assertNoDonorSecrets(p, 'params');
  const { sourceAccount, destinationAccount = sourceAccount, destinationAmount, sourceCurrencies, sendMax, ledgerIndex = 'validated' } = p;
  if (!isClassic(sourceAccount)) fail('invalid_account', 'sourceAccount must be a classic XRPL address');
  if (!isClassic(destinationAccount)) fail('invalid_destination');
  const dest = normalizeAmount(destinationAmount, 'destinationAmount');
  if (sourceCurrencies !== undefined && sendMax !== undefined) {
    fail('invalid_path_request', 'xrpl.org: send_max cannot be used with source_currencies');
  }
  const params = {
    source_account: sourceAccount,
    destination_account: destinationAccount,
    destination_amount: dest,
    ledger_index: ledgerIndex,
  };
  if (sourceCurrencies !== undefined) {
    if (!Array.isArray(sourceCurrencies) || sourceCurrencies.length === 0 || sourceCurrencies.length > MAX_SOURCE_CURRENCIES) {
      fail('invalid_source_currencies', `sourceCurrencies must list 1-${MAX_SOURCE_CURRENCIES} currencies`);
    }
    params.source_currencies = sourceCurrencies.map((c) => {
      if (!c || typeof c !== 'object') fail('invalid_source_currencies');
      if (c.currency === 'XRP') {
        if (c.issuer !== undefined) fail('invalid_source_currencies', 'XRP has no issuer');
        return { currency: 'XRP' };
      }
      if (!isCurrencyCode(c.currency)) fail('invalid_source_currencies');
      if (c.issuer !== undefined && !isClassic(c.issuer)) fail('invalid_source_currencies');
      return c.issuer ? { currency: c.currency, issuer: c.issuer } : { currency: c.currency };
    });
    if (typeof dest === 'string' && params.source_currencies.every((c) => c.currency === 'XRP')) {
      fail('invalid_path_request', 'XRP to XRP needs no path finding; a direct Payment carries no Paths or SendMax');
    }
  }
  if (sendMax !== undefined) {
    const max = normalizeAmount(sendMax, 'sendMax');
    if (typeof max === 'string' && typeof dest === 'string') fail('invalid_path_request', 'XRP to XRP needs no path finding');
    params.send_max = max;
  }
  if (sourceAccount === destinationAccount && (sendMax === undefined && sourceCurrencies === undefined)
    && typeof dest === 'string') {
    fail('invalid_path_request', 'a self-conversion into XRP must name the source currencies or send_max');
  }
  return {
    websocket: { command: 'ripple_path_find', ...params },
    json_rpc: { method: 'ripple_path_find', params: [params] },
  };
}

function amountUsesXrp(amount) {
  return typeof amount === 'string';
}

function pathTouchesXrp(path) {
  return Array.isArray(path) && path.some((step) => step && step.currency === 'XRP' && !step.issuer && !step.account);
}

/**
 * Turn a ripple_path_find result into slippage-bounded, unsigned Payment templates.
 * Exact delivery (default): Amount = destination amount, SendMax = source * (1 + slippage), rounded up.
 * Bounded partial delivery: also sets tfPartialPayment and DeliverMin = destination * (1 - slippage),
 * rounded down; the receiver must read delivered_amount, never Amount (xrpl.org partial payments).
 */
function summarizeBridgeQuote(pathFindResult, { slippageBps = DEFAULT_SLIPPAGE_BPS, allowPartial = false } = {}) {
  const bps = normalizeSlippage(slippageBps);
  const result = pathFindResult && (pathFindResult.result || pathFindResult);
  if (!result || !Array.isArray(result.alternatives)) fail('invalid_path_result');
  const account = result.source_account;
  const destination = result.destination_account;
  if (!isClassic(account) || !isClassic(destination)) fail('invalid_path_result');
  const destinationAmount = normalizeAmount(result.destination_amount, 'destination_amount');

  const alternatives = result.alternatives.map((alt, index) => {
    const source = normalizeAmount(alt.source_amount, `alternatives[${index}].source_amount`);
    const paths = Array.isArray(alt.paths_computed) ? alt.paths_computed : [];
    const sendMax = typeof source === 'string'
      ? scaleDrops(source, 10000n + bps, 10000n, true)
      : { ...source, value: scaleTokenValue(source.value, 10000n + bps, 10000n, true) };
    const template = {
      TransactionType: 'Payment',
      Account: account,
      Destination: destination,
      Amount: destinationAmount,
      SendMax: sendMax,
    };
    if (paths.length > 0) template.Paths = paths;
    let deliverMin = null;
    if (allowPartial) {
      deliverMin = typeof destinationAmount === 'string'
        ? scaleDrops(destinationAmount, 10000n - bps, 10000n, false)
        : { ...destinationAmount, value: scaleTokenValue(destinationAmount.value, 10000n - bps, 10000n, false) };
      template.Flags = TF_PARTIAL_PAYMENT;
      template.DeliverMin = deliverMin;
    }
    const bridgesThroughXrp = amountUsesXrp(source) || amountUsesXrp(destinationAmount)
      || paths.some(pathTouchesXrp);
    return {
      source_amount: source,
      send_max: sendMax,
      deliver_min: deliverMin,
      path_count: paths.length,
      bridges_through_xrp: bridgesThroughXrp,
      unsigned_payment: template,
    };
  });

  return {
    network: NETWORK,
    destination_amount: destinationAmount,
    slippage_bps: Number(bps),
    alternatives,
    best: alternatives[0] || null,
    no_path: alternatives.length === 0,
    signed_by_verichar: false,
    notes: [
      'Quotes go stale; refresh with path_find or a new ripple_path_find right before signing.',
      'Compare results from more than one independent server (xrpl.org ripple_path_find guidance).',
      'Payments do not auto-bridge by default; these Paths route through XRP order books when that is cheaper.',
      'The donor signs and submits the Payment from their own wallet; VeriChar never signs.',
    ],
  };
}

/** Optional live, read-only quote on XRPL Testnet. `client` must be a connected Testnet client. */
async function fetchTestnetPathQuote(client, params, options = {}) {
  const request = buildPathFindRequest(params);
  const response = await client.request(request.websocket);
  return { request: request.websocket, raw: response.result, quote: summarizeBridgeQuote(response.result, options) };
}

// ---------------------------------------------------------------------------
// 3) Non-custodial on-ramp adapters and public catalog
// ---------------------------------------------------------------------------

function envPresent(env, name) {
  return typeof env[name] === 'string' && env[name].trim() !== '';
}

const PROVIDERS = Object.freeze({
  xaman: { name: 'Xaman (formerly Xumm) by XRPL Labs', keyEnv: 'XAMAN_API_KEY' },
  moonpay: { name: 'MoonPay', keyEnv: 'MOONPAY_PUBLISHABLE_KEY' },
  coinbase: { name: 'Coinbase Onramp', keyEnv: 'COINBASE_ONRAMP_APP_ID' },
});

const INTENT_FIELDS = new Set(['provider', 'donorAccount', 'destinationWallet', 'destinationTag', 'asset', 'fiatCurrency', 'fiatAmount', 'controlledAddresses']);

/**
 * Describe (never execute) how a donor funds THEIR OWN XRPL wallet through a provider.
 * destinationWallet must equal donorAccount: an on-ramp never pays VeriChar or an exchange tag.
 */
function buildOnRampIntent(p = {}, env = process.env) {
  if (!p || typeof p !== 'object' || Array.isArray(p)) fail('invalid_body');
  assertNoDonorSecrets(p, 'params');
  for (const key of Object.keys(p)) if (!INTENT_FIELDS.has(key)) fail('unknown_field', `unsupported field ${key}`);
  const { provider, donorAccount, destinationWallet, destinationTag, asset = 'XRP', fiatCurrency = 'USD', fiatAmount } = p;
  if (!Object.hasOwn(PROVIDERS, provider)) fail('unknown_provider');
  if (!isClassic(donorAccount)) fail('invalid_account', 'donorAccount must be a classic XRPL address');
  if (destinationWallet !== donorAccount) {
    fail('non_custodial_destination_required', 'destination_wallet must be the donor\'s own XRPL wallet');
  }
  if (destinationTag !== undefined) {
    fail('non_custodial_destination_required', 'a destination tag implies a hosted (custodial) account; use a self-custody wallet');
  }
  const controlled = p.controlledAddresses || parseControlledAddresses(env.VERICHAR_CONTROLLED_ADDRESSES_JSON || '[]');
  if (controlled.has(destinationWallet)) fail('custodial_address_rejected');
  if (asset !== 'XRP') fail('unsupported_asset', 'on-ramps deliver XRP to the donor wallet; XRPL tokens are reached by path finding afterwards');
  if (!/^[A-Z]{3}$/.test(fiatCurrency)) fail('invalid_fiat_currency');
  if (fiatAmount !== undefined && (typeof fiatAmount !== 'string' || !/^\d{1,7}(\.\d{1,2})?$/.test(fiatAmount))) fail('invalid_fiat_amount');

  const configured = envPresent(env, PROVIDERS[provider].keyEnv);
  const base = {
    provider,
    provider_name: PROVIDERS[provider].name,
    destination_wallet: destinationWallet,
    destination_is_donor_wallet: true,
    verichar_custody: false,
    verichar_receives_funds: false,
    partnership: 'none_claimed',
    status: configured ? 'adapter_configured_pending_launch' : 'adapter_ready_unconfigured',
    live_checkout: false,
  };

  if (provider === 'xaman') {
    return {
      ...base,
      wallet_setup: 'The donor installs Xaman from xaman.app and creates or imports a wallet on their own device. Keys never leave the device.',
      connect_payload: { txjson: { TransactionType: 'SignIn' }, options: { submit: false, expire: 10 } },
      api_endpoint: XAMAN_PAYLOAD_ENDPOINT,
      requires_server_side: ['XAMAN_API_KEY', 'XAMAN_API_SECRET (app credential, never a wallet secret)'],
    };
  }
  if (provider === 'moonpay') {
    const params = new URLSearchParams();
    params.set('apiKey', configured ? env.MOONPAY_PUBLISHABLE_KEY : 'pk_test_UNCONFIGURED');
    params.set('currencyCode', 'xrp');
    params.set('walletAddress', destinationWallet);
    params.set('baseCurrencyCode', fiatCurrency.toLowerCase());
    if (fiatAmount) params.set('baseCurrencyAmount', fiatAmount);
    return {
      ...base,
      environment: 'sandbox',
      widget_host: 'https://buy-sandbox.moonpay.com',
      unsigned_query: `?${params.toString()}`,
      signature_required: true,
      signature_rule: 'HMAC-SHA256 of the URL-encoded query string (with leading ?) using the MoonPay secret key, server-side; '
        + 'the widget refuses a prefilled walletAddress without it. VeriChar does not store that key in this repository.',
      sandbox_note: 'MoonPay lists XRP Ledger Testnet for sandbox and delivers only a fraction of the quoted amount.',
    };
  }
  return {
    ...base,
    session_token_request: {
      endpoint: 'https://api.developer.coinbase.com/onramp/v1/token',
      body: { addresses: [{ address: destinationWallet, blockchains: ['xrpl'] }], assets: ['XRP'], clientIp: '<end-user IP, set server-side>' },
      network_name_note: 'Confirm the XRP network name with the Coinbase Buy Options API before launch.',
    },
    onramp_url_template: 'https://pay.coinbase.com/buy/select-asset?sessionToken=<single-use token>&defaultAsset=XRP',
    requires_server_side: ['COINBASE_ONRAMP_APP_ID', 'CDP API key (JWT auth), never shipped to the browser'],
    testnet_note: 'Coinbase Onramp delivers on production networks; it stays unconfigured until VeriChar Mainnet gates pass.',
  };
}

function getDonationRailsCatalog(env = process.env) {
  const status = (name) => (envPresent(env, name) ? 'adapter_configured_pending_launch' : 'adapter_ready_unconfigured');
  return {
    network: NETWORK,
    live_donations: false,
    verichar_custody: 'none',
    verichar_fee: '0%',
    flow: [
      { step: 1, name: 'Create or connect a self-custody XRPL wallet', detail: 'Xaman (or any XRPL wallet). The donor holds the keys.' },
      { step: 2, name: 'Fund the donor\'s own wallet', detail: 'Card, bank, BTC, ETH, SOL, or USDC through an on-ramp that delivers XRP to the donor\'s own address, or XRPL tokens the donor already holds (RLUSD, USD, EUR...).' },
      { step: 3, name: 'Convert on the XRPL if needed', detail: 'A donor-signed cross-currency Payment to self with Paths from ripple_path_find, bounded by SendMax (and DeliverMin for partial payments). Paths can route through XRP order books.' },
      { step: 4, name: 'Lock the gift', detail: 'Donor signs a conditional EscrowCreate (XRP) in Xaman, payable only to the verified vendor, with a mandatory CancelAfter.' },
      { step: 5, name: 'Release or return', detail: 'EscrowFinish after independent verification pays the vendor; EscrowCancel after CancelAfter returns 100% to the donor.' },
    ],
    rails: [
      {
        id: 'xaman', name: PROVIDERS.xaman.name, role: 'Wallet create/connect and donor signing',
        status: status('XAMAN_API_KEY'), builder: 'POST /v1/networks/testnet/xaman/escrow-payload',
        partnership: 'none_claimed', reference: 'https://docs.xaman.dev/',
      },
      {
        id: 'moonpay', name: PROVIDERS.moonpay.name, role: 'Fiat (card/bank) to XRP delivered to the donor\'s own wallet',
        status: status('MOONPAY_PUBLISHABLE_KEY'), partnership: 'none_claimed',
        reference: 'https://dev.moonpay.com/widget/on-ramp/customization/parameters',
      },
      {
        id: 'coinbase_onramp', name: PROVIDERS.coinbase.name, role: 'Fiat, USDC, or Coinbase balance to XRP delivered to the donor\'s own wallet',
        status: status('COINBASE_ONRAMP_APP_ID'), partnership: 'none_claimed',
        reference: 'https://docs.cdp.coinbase.com/onramp/reference',
      },
      {
        id: 'xrpl_native_bridge', name: 'XRPL native cross-currency Payment through XRP', role: 'Any XRPL-issued token to XRP in the donor\'s wallet',
        status: 'implemented_testnet', partnership: 'not_applicable', reference: 'https://xrpl.org/docs/concepts/tokens/decentralized-exchange/autobridging',
      },
    ],
    xrpl_mechanics: {
      auto_bridging: 'Automatic on every OfferCreate. Payments do not auto-bridge by default, but path finding can return Paths with the same effect (xrpl.org).',
      atomicity: 'A cross-currency Payment either delivers within its SendMax/DeliverMin bounds in one validated transaction or fails; it never half-executes.',
      path_finding: 'ripple_path_find (one-shot) or path_find (subscription). Results go stale and should be compared across independent servers.',
      bounds: 'SendMax caps what the donor spends; DeliverMin with tfPartialPayment sets the least that must arrive. Receivers read delivered_amount.',
      liquidity: 'Depends on open DEX and AMM liquidity on the network used. Testnet liquidity is thin and is not a price signal.',
    },
    escrow_assets: {
      xrp: { status: 'implemented_testnet', detail: 'VeriChar builds XRP conditional escrows today.' },
      tokens_xls85: {
        amendment: 'TokenEscrow (XLS-85)',
        ledger_status: 'Enabled on XRPL Mainnet 2026-02-12 (xrpl.org Known Amendments).',
        verichar_status: 'not_implemented',
        limits: 'Trust line tokens need the issuer\'s Allow Trust Line Locking flag; MPTs need Can Escrow and Can Transfer. Issuers can turn the trust line flag off, and authorization and deep-freeze rules apply. VeriChar will add token escrow only after issuer-flag checks and tests.',
      },
    },
    ripple_payments_odl: {
      what_it_is: 'Ripple Payments (which absorbed On-Demand Liquidity) is Ripple\'s licensed, institutional cross-border payment service: XRP is a short-lived bridge between payout partners and local fiat rails.',
      who_uses_it: 'Licensed financial institutions and payment companies under contract with Ripple.',
      verichar_status: 'not_integrated',
      relationship: 'VeriChar is not a Ripple Payments customer or partner. VeriChar uses the open XRPL: donor wallets, DEX path finding through XRP, and native escrow.',
      reference: 'https://docs.ripple.com/products/payments-odl/introduction/concepts/using-on-demand-liquidity',
    },
    guardrails: {
      donation_door: 'POST /v1/donations stays 403 compliance_closed',
      ledger_submission: 'VeriChar never signs or submits; Xaman submits only after the donor signs',
      mainnet: '404 network_unavailable',
      secrets: 'Any seed, key, preimage, fulfillment, mnemonic, or API secret field gets 400 secret_fields_not_accepted',
      destination_rule: 'On-ramps deliver only to the donor\'s own wallet; VeriChar-controlled addresses are rejected',
    },
    references: [
      'https://xrpl.org/docs/concepts/tokens/decentralized-exchange/autobridging',
      'https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/path-and-order-book-methods/ripple_path_find',
      'https://xrpl.org/docs/references/protocol/transactions/types/payment',
      'https://xrpl.org/docs/references/protocol/transactions/types/escrowcreate',
      'https://xrpl.org/docs/concepts/payment-types/escrow',
      'https://xrpl.org/resources/known-amendments',
    ],
  };
}

module.exports = {
  DonationRailError,
  TF_PARTIAL_PAYMENT,
  MAX_SLIPPAGE_BPS,
  MAX_CANCEL_AFTER_SECONDS,
  XAMAN_PAYLOAD_ENDPOINT,
  assertNoDonorSecrets,
  parseControlledAddresses,
  scaleTokenValue,
  buildXamanEscrowPayload,
  buildPathFindRequest,
  summarizeBridgeQuote,
  fetchTestnetPathQuote,
  buildOnRampIntent,
  getDonationRailsCatalog,
};
