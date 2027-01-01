'use strict';

/**
 * The one switch point for the asset a checkout quote locks and an escrow link matches.
 * Today it is XRP, priced in drops, on Testnet. Needs themselves stay in USD cents.
 * A future settlement asset plugs in here by adding its own amount check; nothing else
 * in the quote, link, match or oracle-rule paths should assume XRP drops.
 */
const CHECKOUT_ASSET = 'XRP';

/** True when `amount` is a ledger amount in the checkout asset's own units (XRP: drops string). */
function isCheckoutLedgerAmount(amount) {
  if (CHECKOUT_ASSET === 'XRP') return typeof amount === 'string';
  return false;
}

/** True when `amount` is a positive whole amount of the checkout asset (XRP: drops). */
function isPositiveCheckoutAmount(amount) {
  if (CHECKOUT_ASSET === 'XRP') return typeof amount === 'string' && /^[1-9]\d{0,17}$/.test(amount);
  return false;
}

module.exports = { CHECKOUT_ASSET, isCheckoutLedgerAmount, isPositiveCheckoutAmount };
