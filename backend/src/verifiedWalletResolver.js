'use strict';

/**
 * Binds the XRPL wallet already stored on a verified charity or vendor application to that
 * party's email-first account, once the account has a FULL session (passcode + second factor).
 * The verified email proved control of the contact on the verified application, so the party
 * does not have to link Xaman again.
 *
 * Account authentication only: it records no wallet-proof evidence, and XRPL transactions still
 * need the party's own signature. Fail closed: anything missing, ambiguous, mismatched, blocked,
 * or unreadable leaves the account unlinked (the existing wallet link flow still works), and no
 * email or private application data is ever logged or returned.
 */

const xrpl = require('xrpl');
const { normalizeEin } = require('./irsRegistry');
const { blocked, accountUnavailable } = require('./charityAccountBridge');
const { toClassicAddress } = require('./charityPortal');

const ROLES = new Set(['charity', 'vendor']);
const PAGE = 500;

function einOf(value) {
  try { return normalizeEin(value); } catch { return null; }
}

const classic = (value) => (typeof value === 'string' && xrpl.isValidClassicAddress(value) ? value : null);

function normalizeEmail(value) {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

/**
 * @param {object} deps
 * @param {object} deps.applicationStore  needs listApplicationsPage({ kind, limit, offset }) and getForReview(id)
 * @param {() => Buffer} deps.dataKey     current application data key
 * @param {(record: object, key: Buffer) => object} deps.openPrivate  decrypts private_data (rotation-aware)
 * @param {(account: object) => string|null} deps.openContact  opens the account's sealed sign-in contact
 * @param {(id: string) => Promise<object|null>} [deps.resolveApplication]  current row incl. review flags
 * @param {Set<string>|(() => Set<string>)} [deps.controlledAddresses]  VeriChar-controlled addresses
 */
function createVerifiedWalletResolver({
  applicationStore,
  dataKey,
  openPrivate,
  openContact,
  resolveApplication = null,
  controlledAddresses = new Set(),
  linkAddress,
  now = Date.now,
}) {
  const controlled = () => (typeof controlledAddresses === 'function' ? controlledAddresses() : controlledAddresses) || new Set();

  /** Every application of this kind. A capped read could hide a second match. */
  async function readAll(kind) {
    const all = [];
    for (let offset = 0; ; offset += PAGE) {
      const rows = await applicationStore.listApplicationsPage({ kind, limit: PAGE, offset });
      if (!Array.isArray(rows)) return null;
      for (const row of rows) {
        if (!row || row.kind !== kind) continue;
        const data = openPrivate(row, dataKey());
        if (!data || typeof data !== 'object') return null;
        all.push({ row, data });
      }
      if (rows.length < PAGE) return all;
    }
  }

  /** The one wallet this account may be bound to, or null. Throws only on read / decrypt errors. */
  async function resolveAddress(role, email) {
    if (!applicationStore || typeof applicationStore.listApplicationsPage !== 'function'
        || typeof applicationStore.getForReview !== 'function') return null;
    const all = await readAll(role);
    if (!all) return null;

    // Unverified applications are ignored: a stranger's duplicate submission cannot block a verified party.
    const verified = all.filter((a) => a.row.status === 'verified');
    const matching = verified.filter((a) => normalizeEmail(a.data.contactEmail) === email);
    if (matching.length !== 1) return null;
    const chosen = matching[0];
    if (blocked(chosen.row)) return null;

    const address = classic(chosen.data.xrplAccount);
    if (!address || controlled().has(address)) return null;
    const ein = role === 'charity' ? einOf(chosen.data.taxId) : null;
    if (role === 'charity' && !ein) return null;

    // Another verified application of this role on the same wallet (or, for charities, the same EIN)
    // makes the mapping ambiguous.
    // Compare wallets in classic form, so the same wallet written as an X-address still counts.
    const conflicts = verified.filter((a) => a.row.id !== chosen.row.id
      && (toClassicAddress(a.data.xrplAccount) === address
        || [a.row.xrpl_account, a.row.wallet_proof_account].some((v) => v != null && toClassicAddress(v) === address)
        || (role === 'charity' && einOf(a.data.taxId) === ein)));
    if (conflicts.length) return null;

    const current = resolveApplication ? await resolveApplication(chosen.row.id) : await applicationStore.getForReview(chosen.row.id);
    if (!current || current.id !== chosen.row.id || current.kind !== role || current.status !== 'verified') return null;
    if (blocked(current) || blocked(chosen.row)) return null;
    const privateData = openPrivate(current, dataKey());
    if (!privateData || typeof privateData !== 'object') return null;
    if (classic(privateData.xrplAccount) !== address || normalizeEmail(privateData.contactEmail) !== email) return null;
    if (role === 'charity' && einOf(privateData.taxId) !== ein) return null;
    for (const record of [chosen.row, current]) {
      for (const field of ['xrpl_account', 'wallet_proof_account']) {
        if (record[field] != null && classic(record[field]) !== address) return null;
      }
    }
    return address;
  }

  /**
   * Bind the wallet when every condition holds. Returns the linked address, or null when the
   * account stays as it was. Never throws: a failure leaves the account unlinked.
   */
  async function bindVerifiedWallet(ctx) {
    try {
      if (!ctx || !ctx.session || !ctx.account) return null;
      const { session, account } = ctx;
      const nowMs = now();
      if (!ROLES.has(account.role)) return null;
      if (account.address != null) return null;
      if (session.revokedAt || account.deletedAt) return null;
      const expires = new Date(session.expiresAt).getTime();
      if (!Number.isFinite(expires) || expires <= nowMs) return null;
      if (session.passcodeOk !== true || session.secondFactorOk !== true) return null;
      if (accountUnavailable(account, nowMs)) return null;
      if (account.contactMethod !== 'email' || !account.contactVerifiedAt || !account.contactEnc) return null;
      if (typeof openContact !== 'function' || typeof linkAddress !== 'function') return null;

      const email = normalizeEmail(openContact(account));
      if (!email) return null;
      const address = await resolveAddress(account.role, email);
      if (!address) return null;

      // Atomic: writes only while address IS NULL, and refuses a wallet another account of this role holds.
      const out = await linkAddress(account.id, address, nowMs);
      if (!out || !out.account || out.account.address !== address) return null;
      return address;
    } catch {
      return null;
    }
  }

  return { bindVerifiedWallet };
}

module.exports = { createVerifiedWalletResolver };
