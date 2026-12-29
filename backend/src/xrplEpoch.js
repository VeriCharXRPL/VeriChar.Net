'use strict';

/**
 * XRP Ledger time, in one place.
 *
 * Ledger times (Escrow CancelAfter / FinishAfter, credential Expiration, ledger close time)
 * are seconds since the Ripple Epoch, 2000-01-01T00:00:00Z, which is Unix second 946684800.
 * https://xrpl.org/docs/references/protocol/data-types/basic-data-types#specifying-time
 *
 * These helpers give exactly the same results as the xrpl.js 4.7.0 time functions they
 * replace (unixTimeToRippleTime rounds milliseconds to the nearest second), so stored
 * values and API output do not change.
 */

const XRPL_EPOCH_OFFSET_SECONDS = 946684800;

/** Unix milliseconds -> XRPL-epoch seconds (same as xrpl.unixTimeToRippleTime). */
function toXrplTime(unixMs) {
  return Math.round(unixMs / 1000) - XRPL_EPOCH_OFFSET_SECONDS;
}

/** XRPL-epoch seconds -> Unix milliseconds (same as xrpl.rippleTimeToUnixTime). */
function fromXrplTime(xrplSeconds) {
  return (xrplSeconds + XRPL_EPOCH_OFFSET_SECONDS) * 1000;
}

/** ISO 8601 string or Date -> XRPL-epoch seconds (same as xrpl.isoTimeToRippleTime). */
function isoToXrplTime(iso8601) {
  const date = typeof iso8601 === 'string' ? new Date(iso8601) : iso8601;
  return toXrplTime(date.getTime());
}

/** XRPL-epoch seconds -> ISO 8601 string, or null when the value is not an integer. */
function xrplTimeToIso(xrplSeconds) {
  return Number.isInteger(xrplSeconds) ? new Date(fromXrplTime(xrplSeconds)).toISOString() : null;
}

module.exports = {
  XRPL_EPOCH_OFFSET_SECONDS,
  toXrplTime,
  fromXrplTime,
  isoToXrplTime,
  xrplTimeToIso,
};
