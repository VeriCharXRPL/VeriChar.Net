'use strict';

/**
 * Token escrow prep (TokenEscrow, XLS-85). Built, tested and switched OFF by default.
 *
 * The active RLUSD path stays "convert to XRP, then escrow XRP" (donationRails.js). Nothing
 * here signs, submits or holds funds: it only builds the unsigned EscrowCreate a donor would
 * sign in their own wallet, and checks a ledger escrow against the gift it should be.
 * Zero custody, 0% platform fee.
 *
 * A trust line token can be escrowed only when:
 *   - the TokenEscrow amendment is enabled on the network, and
 *   - the issuer has lsfAllowTrustLineLocking (0x40000000) set on its AccountRoot.
 * Otherwise EscrowCreate fails with tecNO_PERMISSION.
 * https://xrpl.org/docs/references/protocol/transactions/types/escrowcreate
 * https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/accountroot
 * https://xrpl.org/docs/concepts/payment-types/escrow
 */

const xrpl = require('xrpl');
const { DonationRailError, MAX_CANCEL_AFTER_SECONDS, parseControlledAddresses } = require('./donationRails');
const { isPreimageSha256Condition } = require('./condition');
const { toXrplTime } = require('./xrplEpoch');

const TOKEN_ESCROW_AMENDMENT = 'TokenEscrow';
const LSF_ALLOW_TRUST_LINE_LOCKING = 0x40000000;
const TOKEN_ESCROW_INPUT_FIELDS = new Set([
  'account', 'destination', 'destinationTag', 'amount', 'condition', 'cancelAfter', 'finishAfter',
  'controlledAddresses', 'nowMs',
]);

/** Off unless TOKEN_ESCROW_ENABLED is exactly "true". Any other non-empty value refuses to start. */
function resolveTokenEscrowEnabled(env = process.env) {
  const raw = env.TOKEN_ESCROW_ENABLED === undefined ? '' : String(env.TOKEN_ESCROW_ENABLED).trim();
  if (raw !== '' && raw !== 'true' && raw !== 'false') {
    throw new Error(`SECURITY: TOKEN_ESCROW_ENABLED must be "true" or "false" (got ${JSON.stringify(raw)}). Refusing to start.`);
  }
  return raw === 'true';
}

resolveTokenEscrowEnabled();

const fail = (code, message) => { throw new DonationRailError(code, message); };
const isClassic = (a) => typeof a === 'string' && xrpl.isValidClassicAddress(a);

/** Issued-currency amount { currency, issuer, value }. XRP drops are refused: XRP uses the existing builder. */
function normalizeTokenAmount(amount) {
  if (!amount || typeof amount !== 'object' || Array.isArray(amount)) fail('invalid_amount', 'amount must be { currency, issuer, value }');
  const keys = Object.keys(amount).sort().join(',');
  if (keys !== 'currency,issuer,value') fail('invalid_amount', 'amount must be { currency, issuer, value }');
  const { currency, issuer, value } = amount;
  const codeOk = typeof currency === 'string'
    && ((/^[A-Za-z0-9?!@#$%^&*<>(){}[\]|]{3}$/.test(currency) && currency.toUpperCase() !== 'XRP')
      || (/^[0-9A-Fa-f]{40}$/.test(currency) && !/^00/.test(currency)));
  if (!codeOk) fail('invalid_currency', 'amount.currency must be a 3-character code (not XRP) or 40 hex');
  if (!isClassic(issuer)) fail('invalid_issuer', 'amount.issuer must be a classic XRPL address');
  if (typeof value !== 'string' || !/^\d+(\.\d+)?$/.test(value) || /^0+(\.0+)?$/.test(value)) {
    fail('invalid_amount', 'amount.value must be a positive decimal string');
  }
  if (value.replace('.', '').replace(/^0+/, '').replace(/0+$/, '').length > 15) {
    fail('invalid_amount', 'amount.value has more than 15 significant digits');
  }
  return { currency, issuer, value };
}

/** Compare two token values exactly, ignoring trailing zeros ("1.50" equals "1.5"). */
function canonicalValue(value) {
  const [whole, frac = ''] = String(value).split('.');
  const w = whole.replace(/^0+/, '') || '0';
  const f = frac.replace(/0+$/, '');
  return f ? `${w}.${f}` : w;
}

/** Does the issuer's AccountRoot have lsfAllowTrustLineLocking set? Unknown fails closed. */
async function issuerAllowsTrustLineLocking(client, issuer) {
  if (!isClassic(issuer)) return false;
  try {
    const response = await client.request({ command: 'account_info', account: issuer, ledger_index: 'validated' });
    const flags = response.result?.account_data?.Flags;
    return Number.isSafeInteger(flags) && (flags & LSF_ALLOW_TRUST_LINE_LOCKING) === LSF_ALLOW_TRUST_LINE_LOCKING;
  } catch {
    return false;
  }
}

/**
 * Can token escrow be used for this issuer right now? Needs the switch, the amendment and
 * the issuer flag. Every unknown answer is "no".
 */
async function tokenEscrowAvailability({ client, amendments, issuer, enabled = resolveTokenEscrowEnabled() } = {}) {
  if (enabled !== true) return { available: false, reason: 'token_escrow_off' };
  if (!amendments || typeof amendments.isEnabled !== 'function' || !(await amendments.isEnabled(TOKEN_ESCROW_AMENDMENT))) {
    return { available: false, reason: 'token_escrow_amendment_disabled' };
  }
  if (!(await issuerAllowsTrustLineLocking(client, issuer))) {
    return { available: false, reason: 'issuer_locking_not_allowed' };
  }
  return { available: true, reason: null };
}

/**
 * Build the unsigned conditional EscrowCreate for an issued-currency gift, for the donor to
 * sign in their own wallet. Refused unless token escrow is available for the issuer.
 */
async function buildTokenEscrowCreate(p = {}, deps = {}) {
  if (!p || typeof p !== 'object' || Array.isArray(p)) fail('invalid_body');
  for (const key of Object.keys(p)) {
    if (!TOKEN_ESCROW_INPUT_FIELDS.has(key)) fail('unknown_field', `unsupported field ${key}`);
  }
  const { account, destination, destinationTag, condition, cancelAfter, finishAfter, nowMs = Date.now() } = p;
  const amount = normalizeTokenAmount(p.amount);
  const availability = await tokenEscrowAvailability({ ...deps, issuer: amount.issuer });
  if (!availability.available) fail(availability.reason, 'token escrow is not available for this issuer');

  if (!isClassic(account)) fail('invalid_account', 'account must be the donor classic XRPL address');
  if (!isClassic(destination)) fail('invalid_destination', 'destination must be the vendor classic XRPL address');
  if (account === destination) fail('invalid_destination', 'destination must differ from the donor account');
  const controlled = p.controlledAddresses || parseControlledAddresses();
  if (controlled.has(account) || controlled.has(destination) || controlled.has(amount.issuer)) {
    fail('custodial_address_rejected', 'VeriChar-controlled addresses can never own or receive a donor escrow');
  }
  if (!isPreimageSha256Condition(condition)) fail('invalid_condition', 'condition must be a canonical PREIMAGE-SHA-256 condition');
  const nowRipple = toXrplTime(nowMs);
  if (!Number.isInteger(cancelAfter) || cancelAfter <= nowRipple) {
    fail('invalid_cancel_after', 'cancelAfter is mandatory and must be in the future (Ripple epoch seconds)');
  }
  if (cancelAfter > nowRipple + MAX_CANCEL_AFTER_SECONDS) {
    fail('invalid_cancel_after', `cancelAfter must be at most ${MAX_CANCEL_AFTER_SECONDS / 86400} days from now`);
  }
  if (finishAfter !== undefined && (!Number.isInteger(finishAfter) || finishAfter >= cancelAfter || finishAfter <= nowRipple)) {
    fail('invalid_finish_after', 'finishAfter must be an integer in the future and before cancelAfter');
  }
  if (!Number.isInteger(destinationTag) || destinationTag < 1 || destinationTag > 0xFFFFFFFF) {
    fail('invalid_destination_tag', 'destinationTag is mandatory: an integer from 1 to 4294967295');
  }
  const tx = {
    TransactionType: 'EscrowCreate',
    Account: account,
    Destination: destination,
    Amount: amount,
    Condition: condition.toUpperCase(),
    CancelAfter: cancelAfter,
  };
  if (finishAfter !== undefined) tx.FinishAfter = finishAfter;
  tx.DestinationTag = destinationTag;
  return tx;
}

/**
 * Does a ledger Escrow entry (or validated EscrowCreate) match the expected token gift?
 * expected = { account, destination, destinationTag, amount: { currency, issuer, value }, condition, cancelAfter, finishAfter? }
 * FinishAfter must equal expected.finishAfter, or be absent when no finishAfter is expected.
 */
function tokenEscrowMatches(entry, expected) {
  if (!entry || !expected) return false;
  const amount = entry.Amount;
  if (!amount || typeof amount !== 'object') return false;
  let want;
  try { want = normalizeTokenAmount(expected.amount); } catch { return false; }
  const sameCurrency = typeof amount.currency === 'string'
    && (amount.currency.length === 40 || want.currency.length === 40
      ? amount.currency.toUpperCase() === xrplCurrencyHex(want.currency)
      : amount.currency === want.currency);
  return sameCurrency
    && amount.issuer === want.issuer
    && typeof amount.value === 'string' && canonicalValue(amount.value) === canonicalValue(want.value)
    && entry.Account === expected.account
    && entry.Destination === expected.destination
    && Number(entry.DestinationTag) === Number(expected.destinationTag)
    && String(entry.Condition || '').toUpperCase() === String(expected.condition || '').toUpperCase()
    && Number(entry.CancelAfter) === Number(expected.cancelAfter)
    && (expected.finishAfter === undefined
      ? !Object.hasOwn(entry, 'FinishAfter')
      : Number.isInteger(expected.finishAfter) && entry.FinishAfter === expected.finishAfter);
}

/** Ledger entries show non-standard currency codes as 40 hex; compare in that form. */
function xrplCurrencyHex(code) {
  if (/^[0-9A-Fa-f]{40}$/.test(code)) return code.toUpperCase();
  return Buffer.from(code, 'ascii').toString('hex').toUpperCase().padEnd(40, '0');
}

module.exports = {
  TOKEN_ESCROW_AMENDMENT,
  LSF_ALLOW_TRUST_LINE_LOCKING,
  resolveTokenEscrowEnabled,
  normalizeTokenAmount,
  issuerAllowsTrustLineLocking,
  tokenEscrowAvailability,
  buildTokenEscrowCreate,
  tokenEscrowMatches,
};
