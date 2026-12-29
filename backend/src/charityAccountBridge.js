'use strict';

/**
 * Maps a FULL charity account session (passcode + second factor) to exactly one verified
 * charity application. This is account authentication only: it creates no wallet session and
 * records no wallet-proof evidence. XRPL transactions still need the party's own signature.
 */

const xrpl = require('xrpl');
const { NETWORK } = require('./config');
const { normalizeEin } = require('./irsRegistry');
const { toClassicAddress } = require('./charityPortal');

const ACCOUNT_TOKEN_RE = /^vcas_[0-9a-f]{64}$/;
const PAGE = 500;

class BridgeError extends Error {
  constructor(status, code, extra = {}) {
    super(code);
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}
const deny = (status, code, extra) => { throw new BridgeError(status, code, extra); };

function einOf(value) {
  try { return normalizeEin(value); } catch { return null; }
}

/** Explicit account credentials on /v1/charity/* only. Cookies do not open this bridge. */
function selectAccountToken(request) {
  let path;
  try { path = new URL(request.url || '/', 'http://localhost').pathname; } catch { return null; }
  const handoff = request.method === 'POST' && /^\/v1\/custody\/release-kits\/[0-9A-Fa-f]{78}\/charity-half$/.test(path);
  if (!path.startsWith('/v1/charity/') && !handoff) return null;
  const headers = request.headers || {};
  const auth = headers.authorization;
  const custom = headers['x-verichar-account-session'];
  const bearer = typeof auth === 'string' && auth.startsWith('Bearer vcas_') ? auth.slice(7) : null;
  if (bearer === null && custom === undefined) return null;
  if (auth !== undefined && bearer === null) deny(401, 'unauthorized');
  if (bearer !== null && !ACCOUNT_TOKEN_RE.test(bearer)) deny(401, 'unauthorized');
  if (custom !== undefined && (typeof custom !== 'string' || !ACCOUNT_TOKEN_RE.test(custom))) deny(401, 'unauthorized');
  if (bearer !== null && custom !== undefined && bearer !== custom) deny(401, 'conflicting_sessions');
  return custom !== undefined ? custom : bearer;
}

function blocked(record) {
  if (!record) return true;
  if (record.flagged_at || record.flagged || record.suspended || record.revoked
      || record.suspended_at || record.revoked_at || record.deleted_at || record.deletedAt) return true;
  return false;
}

/** A flagged, suspended, revoked, or otherwise inactive account, or one locked right now. */
function accountUnavailable(account, nowMs) {
  if (!account) return true;
  if (account.flagged || account.flaggedAt || account.suspended || account.suspendedAt || account.revoked || account.revokedAt
      || (account.status != null && !['active', 'verified'].includes(account.status))) return true;
  if (account.lockedUntil && new Date(account.lockedUntil).getTime() > nowMs) return true;
  return false;
}

function createCharityAccountBridge({ loadAccountSession, applicationStore, resolveCharity, keys, openPrivate, controlledAddresses = new Set(), now }) {
  async function accountFor(token, request = null) {
    if (NETWORK !== 'testnet') deny(403, 'testnet_only');
    if (typeof loadAccountSession !== 'function') deny(401, 'unauthorized');
    const ctx = await loadAccountSession(token, request);
    if (!ctx || !ctx.session || !ctx.account) deny(401, 'session_expired_or_invalid');
    const { session, account } = ctx;
    const nowMs = now();
    const expires = new Date(session.expiresAt).getTime();
    if (session.revokedAt || !Number.isFinite(expires) || expires <= nowMs || account.deletedAt) {
      deny(401, 'session_expired_or_invalid');
    }
    if (session.passcodeOk !== true || session.secondFactorOk !== true) deny(403, 'second_factor_required');
    if (account.role !== 'charity') deny(403, 'account_mismatch', { expectedRole: 'charity' });
    if (accountUnavailable(account, nowMs)) deny(403, 'account_unavailable');
    if (!account.address) deny(403, 'wallet_link_required');
    if (typeof account.address !== 'string' || !xrpl.isValidClassicAddress(account.address)) deny(403, 'invalid_account_address');
    if (controlledAddresses.has(account.address)) deny(403, 'account_mismatch');
    return ctx;
  }

  async function resolve(token, request = null) {
    const { session, account } = await accountFor(token, request);
    if (!applicationStore || typeof applicationStore.listCharityApplicationsPage !== 'function') {
      deny(503, 'charity_portal_unavailable');
    }
    const k = keys();
    const address = account.address;
    const linkedEins = [account.ein, account.taxId].filter((v) => v != null && v !== '').map(einOf);
    if (linkedEins.some((v) => !v) || new Set(linkedEins).size > 1) deny(403, 'charity_link_mismatch');
    const linkedEin = linkedEins[0] || null;

    // Read every charity application: a capped lookup could hide a second matching charity.
    const all = [];
    let after = null;
    for (;;) {
      const rows = await applicationStore.listCharityApplicationsPage(after, PAGE);
      if (!Array.isArray(rows)) deny(503, 'charity_portal_unavailable');
      for (const row of rows) {
        if (!row || row.kind !== 'charity') continue;
        let data;
        try {
          data = openPrivate(row, k.dataKey);
        } catch {
          deny(503, 'charity_portal_unavailable');
        }
        if (!data || typeof data !== 'object') deny(503, 'charity_portal_unavailable');
        all.push({ row, data, address: toClassicAddress(data.xrplAccount), ein: einOf(data.taxId) });
      }
      if (rows.length < PAGE) break;
      const next = rows[rows.length - 1].id;
      if (!next || next === after) deny(503, 'charity_portal_unavailable');
      after = next;
    }

    const byAddress = all.filter((a) => a.address === address);
    const matching = byAddress.filter((a) => (!linkedEin || a.ein === linkedEin)
      && (!account.applicationId || a.row.id === account.applicationId));
    if (matching.length === 0) {
      deny(403, byAddress.length ? 'charity_link_mismatch' : 'charity_not_found');
    }
    const verified = matching.filter((a) => a.row.status === 'verified');
    if (verified.length === 0) {
      const first = matching[0].row;
      if (first.flagged_at || first.flagged) deny(403, 'charity_under_review');
      deny(403, 'charity_not_verified', { status: first.status });
    }
    if (verified.length > 1) deny(403, 'charity_match_ambiguous');
    const chosen = verified[0];
    if (!chosen.ein) deny(403, 'charity_link_mismatch');

    // Another verified application for this address or this EIN makes the mapping ambiguous.
    const conflicts = all.filter((a) => a.row.id !== chosen.row.id && a.row.status === 'verified'
      && (a.address === address || a.ein === chosen.ein));
    if (conflicts.length) deny(403, 'charity_match_ambiguous');

    const current = resolveCharity ? await resolveCharity(chosen.row.id) : await applicationStore.getForReview(chosen.row.id);
    if (!current || current.id !== chosen.row.id || current.kind !== 'charity') deny(403, 'charity_not_found');
    const privateData = openPrivate(current, k.dataKey);
    if (!privateData || toClassicAddress(privateData.xrplAccount) !== address || einOf(privateData.taxId) !== chosen.ein) {
      deny(403, 'charity_link_mismatch');
    }
    if (current.xrpl_account && toClassicAddress(current.xrpl_account) !== address) deny(403, 'charity_link_mismatch');
    if (current.status !== 'verified') deny(403, 'charity_not_verified', { status: current.status });
    if (blocked(chosen.row) || blocked(current)) deny(403, 'charity_under_review');

    return {
      token,
      session: {
        applicationId: current.id,
        address,
        expiresAt: new Date(session.expiresAt).toISOString(),
        authMethod: 'account',
        accountId: account.id,
      },
      application: current,
      privateData,
      nowMs: now(),
    };
  }

  return { accountFor, resolve };
}

function sendBridgeError(sendJson, response, error) {
  if (error instanceof BridgeError) {
    sendJson(response, error.status, { error: error.code, ...error.extra });
    return;
  }
  console.error('Charity account session could not be resolved.');
  sendJson(response, 503, { error: 'charity_portal_unavailable' });
}

module.exports = { createCharityAccountBridge, selectAccountToken, sendBridgeError, blocked, accountUnavailable };
