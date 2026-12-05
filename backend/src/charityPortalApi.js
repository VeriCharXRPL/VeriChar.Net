'use strict';

/**
 * Charity Portal HTTP routes (Testnet). Mounted by api.js before the closed product doors.
 *
 *   POST /v1/charity/session            wallet-ownership proof -> session (fail closed)
 *   GET  /v1/charity/session            profile and verification status
 *   POST /v1/charity/session/logout     revoke the session
 *   GET  /v1/charity/needs              the signed-in charity's needs (verified only)
 *   POST /v1/charity/needs              create an itemized need (verified only)
 *   POST /v1/charity/needs/:id          edit an open need (verified only)
 *   POST /v1/charity/needs/:id/withdraw withdraw an open need (verified only)
 *   GET  /v1/public/needs[?charity=id]  open needs of verified, publicly listed charities
 *   GET  /v1/charity/portal-config      currencies, limits, and XRPL time constants
 *
 * Nothing here signs, submits, or moves funds. Seeds, keys, preimages, and fulfillments
 * are refused. The 403 compliance_closed product doors in api.js are untouched.
 */

const { randomUUID } = require('node:crypto');
const {
  CharityPortalError,
  CHARITY_STATUS_COPY,
  MAX_CANCEL_AFTER_DAYS,
  MAX_LISTING_DAYS,
  MAX_OPEN_NEEDS,
  MAX_QUANTITY,
  MAX_XRP_DROPS,
  PORTAL_PROOF_DOMAINS,
  RIPPLE_EPOCH_UNIX,
  SESSION_TTL_SECONDS,
  chooseLinkedApplication,
  createSessionToken,
  deriveWalletLinkKey,
  hashSessionToken,
  maskEin,
  portalCurrencies,
  presentNeed,
  readSessionToken,
  sameHex,
  toClassicAddress,
  unlinkableMarker,
  validateNeedInput,
  walletLinkHash,
  walletLinkHashForApplication,
} = require('./charityPortal');
const { verifyOwnershipProof } = require('./walletProof');
const { assertNoSecretKeys } = require('./auditMemo');
const { decryptPrivateData, getApplicationDataKey } = require('./applicationData');

const UUID_RE = '[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';
const NEED_ROUTE = new RegExp(`^/v1/charity/needs/(${UUID_RE})(/withdraw)?$`, 'i');
const UUID_ONLY = new RegExp(`^${UUID_RE}$`, 'i');

const LABELS = Object.freeze({
  network: 'XRPL Testnet only. Mainnet is disabled.',
  verification: 'VeriChar verification is a reviewer attestation about dated public records. It is not an IRS determination, a tax receipt, or a legal sanctions clearance.',
  custody: 'VeriChar never holds funds or keys. Each gift is the donor\'s own conditional escrow payable only to the named vendor.',
  needs: 'A listed need is a request, not a donation. Gifts are made by donors from their own wallets.',
});

function portalConfig() {
  return {
    network: 'testnet',
    currencies: portalCurrencies(),
    limits: {
      maxQuantity: MAX_QUANTITY,
      maxTotalDrops: MAX_XRP_DROPS.toString(),
      maxXrpDecimals: 6,
      cancelAfterDays: { min: 1, max: MAX_CANCEL_AFTER_DAYS },
      maxListingDays: MAX_LISTING_DAYS,
      maxOpenNeeds: MAX_OPEN_NEEDS,
      sessionTtlSeconds: SESSION_TTL_SECONDS,
    },
    xrpl: {
      dropsPerXrp: 1000000,
      rippleEpochUnix: RIPPLE_EPOCH_UNIX,
      escrowTimeFields: 'CancelAfter and FinishAfter are seconds since the Ripple Epoch (2000-01-01T00:00:00Z).',
    },
    proofDomains: [...PORTAL_PROOF_DOMAINS],
    labels: LABELS,
  };
}

/**
 * @param {object} deps
 * @param {Function} deps.sendJson
 * @param {Function} deps.readBody
 * @param {object} deps.applicationStore
 * @param {object} deps.portalStore
 * @param {object} deps.walletProofNonces
 * @param {string} [deps.applicationDataKey]
 * @param {() => number} deps.now
 * @param {Set<string>} deps.controlledAddresses
 */
function createCharityPortalRoutes({
  sendJson,
  readBody,
  applicationStore,
  portalStore,
  walletProofNonces,
  applicationDataKey,
  now,
  controlledAddresses = new Set(),
  resolveCharity = null,
  onWalletProof = null,
}) {
  function keys() {
    const dataKey = getApplicationDataKey(applicationDataKey);
    return { dataKey, linkKey: deriveWalletLinkKey(dataKey) };
  }

  function methodNotAllowed(response, allow) {
    response.setHeader('allow', allow);
    return sendJson(response, 405, { error: 'method_not_allowed' });
  }

  async function readObjectBody(request, response) {
    const body = await readBody(request);
    if (body === null || typeof body !== 'object' || Array.isArray(body)) {
      sendJson(response, 400, { error: 'invalid_json_or_body_too_large' });
      return null;
    }
    try {
      assertNoSecretKeys(body, 'body');
    } catch {
      sendJson(response, 400, { error: 'secret_fields_not_accepted' });
      return null;
    }
    return body;
  }

  function charityProfile(application, privateData, session) {
    const status = application.status;
    return {
      id: application.id,
      status,
      statusNote: CHARITY_STATUS_COPY[status] || '',
      organizationName: privateData.organizationName || '',
      einMasked: maskEin(privateData.taxId),
      xrplAccount: session.address,
      website: privateData.website || '',
      publicSummary: privateData.publicSummary || '',
      publicListingRequested: application.public_listing === true,
      publicDirectory: status === 'verified' && application.public_listing === true && !application.flagged_at,
      canListNeeds: status === 'verified' && !application.flagged_at,
      underReview: Boolean(application.flagged_at),
      submittedAt: application.created_at ? new Date(application.created_at).toISOString() : null,
      updatedAt: application.updated_at ? new Date(application.updated_at).toISOString() : null,
      network: 'testnet',
    };
  }

  /** Find charity applications linked to (ein, address), backfilling older rows. */
  async function findLinkedApplications(linkKey, dataKey, ein, address) {
    const target = walletLinkHash(linkKey, ein, address);
    if (!target) return [];
    const found = await applicationStore.findCharitiesByWalletLink(target);
    if (found.length > 0) return found;
    // Rows created before wallet links existed: decrypt once, store the link, match.
    const legacy = await applicationStore.listCharitiesWithoutWalletLink(500);
    const matches = [];
    for (const row of legacy) {
      let privateData;
      try {
        privateData = decryptPrivateData(row, dataKey);
      } catch {
        continue;
      }
      // Rows with no EIN or account get a marker that can never equal a real link.
      const hash = walletLinkHashForApplication(linkKey, row.kind, privateData)
        || unlinkableMarker(linkKey, row.id);
      await applicationStore.setWalletLinkHash(row.id, hash);
      if (sameHex(hash, target)) matches.push(row);
    }
    return matches;
  }

  /** Resolve the bearer session; sends 401 and returns null when it is not valid. */
  async function requireSession(request, response) {
    const token = readSessionToken(request);
    if (!token) {
      sendJson(response, 401, { error: 'unauthorized' });
      return null;
    }
    const nowMs = now();
    const session = await portalStore.getSession(hashSessionToken(token), nowMs);
    if (!session) {
      sendJson(response, 401, { error: 'session_expired_or_invalid' });
      return null;
    }
    const application = resolveCharity
      ? await resolveCharity(session.applicationId)
      : await applicationStore.getForReview(session.applicationId);
    if (!application || application.kind !== 'charity') {
      sendJson(response, 401, { error: 'session_expired_or_invalid' });
      return null;
    }
    const privateData = decryptPrivateData(application, keys().dataKey);
    // The application's own wallet must still be the one that signed in.
    if (toClassicAddress(privateData.xrplAccount) !== session.address) {
      sendJson(response, 401, { error: 'session_expired_or_invalid' });
      return null;
    }
    return { token, session, application, privateData, nowMs };
  }

  function requireVerified(ctx, response, { allowFlagged = false } = {}) {
    if (ctx.application.status !== 'verified') {
      sendJson(response, 403, { error: 'charity_not_verified', status: ctx.application.status });
      return false;
    }
    // Re-screening flagged a registry change: listing pauses until a reviewer clears it.
    if (ctx.application.flagged_at && !allowFlagged) {
      sendJson(response, 403, { error: 'charity_under_review' });
      return false;
    }
    return true;
  }

  function sendPortalError(response, error) {
    const payload = { error: error.code };
    if (error.field) payload.field = error.field;
    return sendJson(response, error.status || 400, payload);
  }

  async function handleSessionCreate(request, response) {
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    const challenge = body.challenge;
    if (!challenge || typeof challenge !== 'object' || !PORTAL_PROOF_DOMAINS.includes(challenge.domain)) {
      return sendJson(response, 400, { error: 'invalid_domain' });
    }
    let portalKeys;
    try {
      portalKeys = keys();
    } catch {
      console.error('Charity portal keys are unavailable.');
      return sendJson(response, 503, { error: 'charity_portal_unavailable' });
    }
    const nowMs = now();
    const proof = verifyOwnershipProof({
      challenge, publicKey: body.publicKey, signature: body.signature, nowMs,
    });
    if (!proof.valid) return sendJson(response, 401, { error: 'wallet_proof_failed', reason: proof.reason });
    let consumed;
    try {
      consumed = await walletProofNonces.consume({ nonce: challenge.nonce, challengeHash: proof.challengeHash, nowMs });
    } catch {
      console.error('Wallet-proof nonce check failed.');
      return sendJson(response, 503, { error: 'wallet_proof_unavailable' });
    }
    if (!consumed.ok) return sendJson(response, 401, { error: 'wallet_proof_failed', reason: consumed.reason });

    let application;
    let privateData;
    try {
      const linked = await findLinkedApplications(portalKeys.linkKey, portalKeys.dataKey, challenge.ein, challenge.address);
      application = chooseLinkedApplication(linked);
      if (application) privateData = decryptPrivateData(application, portalKeys.dataKey);
    } catch {
      console.error('Charity portal application lookup failed.');
      return sendJson(response, 503, { error: 'application_service_unavailable' });
    }
    // Fail closed: the proven wallet and EIN must belong to one charity application.
    if (!application || !privateData
      || toClassicAddress(privateData.xrplAccount) !== challenge.address
      || privateData.taxId !== challenge.ein) {
      return sendJson(response, 403, { error: 'wallet_not_linked' });
    }

    const token = createSessionToken();
    const expiresAt = new Date(nowMs + SESSION_TTL_SECONDS * 1000).toISOString();
    try {
      await portalStore.createSession({
        tokenHash: hashSessionToken(token), applicationId: application.id, address: challenge.address, expiresAt,
      });
    } catch {
      console.error('Charity session could not be stored.');
      return sendJson(response, 503, { error: 'charity_portal_unavailable' });
    }
    if (onWalletProof) {
      // Evidence for the reviewer checklist: this account proved control for this EIN.
      try {
        await onWalletProof(application.id, challenge.address, nowMs);
      } catch {
        console.error('Wallet-proof evidence could not be recorded.');
      }
    }
    return sendJson(response, 201, {
      session: { token, expiresAt, address: challenge.address, network: 'testnet' },
      charity: charityProfile(application, privateData, { address: challenge.address }),
      labels: LABELS,
    });
  }

  async function handleSessionRead(request, response) {
    const ctx = await requireSession(request, response);
    if (!ctx) return undefined;
    let registryCheck = null;
    if (typeof applicationStore.getIrsEoBmfRecordByEin === 'function') {
      try {
        const record = await applicationStore.getIrsEoBmfRecordByEin(ctx.privateData.taxId);
        registryCheck = { ...record, label: 'Public IRS EO BMF data snapshot. Not an IRS determination letter.' };
      } catch {
        registryCheck = null;
      }
    }
    return sendJson(response, 200, {
      session: { expiresAt: ctx.session.expiresAt, address: ctx.session.address, network: 'testnet' },
      charity: charityProfile(ctx.application, ctx.privateData, ctx.session),
      registryCheck,
      labels: LABELS,
    });
  }

  async function handleNeedWrite(request, response, ctx, needId, withdraw) {
    if (withdraw) {
      const result = await portalStore.withdrawNeed(needId, ctx.application.id, ctx.session.address, ctx.nowMs);
      if (!result) return sendJson(response, 404, { error: 'need_not_found' });
      if (result.conflict) return sendJson(response, 409, { error: 'need_not_open', status: result.status });
      return sendJson(response, 200, { need: presentNeed(result, { nowMs: ctx.nowMs }) });
    }
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    let fields;
    try {
      fields = validateNeedInput(body, { nowMs: ctx.nowMs, charityAddress: ctx.session.address, controlledAddresses });
    } catch (error) {
      if (error instanceof CharityPortalError) return sendPortalError(response, error);
      throw error;
    }
    if (needId) {
      const result = await portalStore.updateNeed(needId, ctx.application.id, fields, ctx.session.address, ctx.nowMs);
      if (!result) return sendJson(response, 404, { error: 'need_not_found' });
      if (result.conflict) return sendJson(response, 409, { error: 'need_not_open', status: result.status });
      return sendJson(response, 200, { need: presentNeed(result, { nowMs: ctx.nowMs }) });
    }
    const created = await portalStore.createNeed(
      { ...fields, id: randomUUID(), applicationId: ctx.application.id },
      ctx.session.address,
      { maxOpen: MAX_OPEN_NEEDS, nowMs: ctx.nowMs }
    );
    if (created.limit) return sendJson(response, 409, { error: 'open_need_limit', limit: MAX_OPEN_NEEDS });
    return sendJson(response, 201, { need: presentNeed(created, { nowMs: ctx.nowMs }) });
  }

  /** @returns {Promise<boolean>} true when the route was handled here. */
  return async function handleCharityPortal(request, response, url) {
    const path = url.pathname;

    if (path === '/v1/charity/portal-config') {
      if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
      sendJson(response, 200, portalConfig());
      return true;
    }

    if (path === '/v1/public/needs') {
      if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
      const charityId = url.searchParams.get('charity');
      if (charityId !== null && !UUID_ONLY.test(charityId)) {
        sendJson(response, 400, { error: 'invalid_charity' });
        return true;
      }
      const nowMs = now();
      try {
        const rows = await portalStore.listPublicNeeds({ nowMs, charityId: charityId ? charityId.toLowerCase() : null });
        sendJson(response, 200, {
          network: 'testnet',
          needs: rows.map((row) => ({ ...presentNeed(row, { nowMs }), charity: row.charity })),
          labels: LABELS,
        });
      } catch {
        console.error('Public needs request failed.');
        sendJson(response, 503, { error: 'charity_portal_unavailable' });
      }
      return true;
    }

    if (path === '/v1/charity/session') {
      try {
        if (request.method === 'POST') await handleSessionCreate(request, response);
        else if (request.method === 'GET') await handleSessionRead(request, response);
        else methodNotAllowed(response, 'GET, POST');
      } catch (error) {
        if (error && error.name === 'JsonDepthError') throw error;
        console.error('Charity session request failed.');
        if (!response.headersSent) sendJson(response, 503, { error: 'charity_portal_unavailable' });
      }
      return true;
    }

    if (path === '/v1/charity/session/logout') {
      if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
      const token = readSessionToken(request);
      if (!token) {
        sendJson(response, 401, { error: 'unauthorized' });
        return true;
      }
      try {
        await portalStore.revokeSession(hashSessionToken(token), now());
        sendJson(response, 200, { signedOut: true });
      } catch {
        console.error('Charity session revoke failed.');
        sendJson(response, 503, { error: 'charity_portal_unavailable' });
      }
      return true;
    }

    const needRoute = NEED_ROUTE.exec(path);
    if (path === '/v1/charity/needs' || needRoute) {
      const isCollection = path === '/v1/charity/needs';
      if (isCollection && !['GET', 'POST'].includes(request.method)) return methodNotAllowed(response, 'GET, POST'), true;
      if (!isCollection && request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
      try {
        const ctx = await requireSession(request, response);
        if (!ctx) return true;
        const readOrWithdraw = (isCollection && request.method === 'GET') || Boolean(needRoute?.[2]);
        if (!requireVerified(ctx, response, { allowFlagged: readOrWithdraw })) return true;
        if (isCollection && request.method === 'GET') {
          const rows = await portalStore.listNeedsForCharity(ctx.application.id);
          sendJson(response, 200, {
            network: 'testnet',
            needs: rows.map((row) => presentNeed(row, { nowMs: ctx.nowMs })),
            publicDirectory: ctx.application.public_listing === true,
            labels: LABELS,
          });
          return true;
        }
        await handleNeedWrite(
          request,
          response,
          ctx,
          isCollection ? null : needRoute[1].toLowerCase(),
          !isCollection && Boolean(needRoute[2])
        );
      } catch (error) {
        if (error && error.name === 'JsonDepthError') throw error;
        console.error('Charity needs request failed.');
        if (!response.headersSent) sendJson(response, 503, { error: 'charity_portal_unavailable' });
      }
      return true;
    }

    return false;
  };
}

module.exports = { createCharityPortalRoutes, portalConfig, LABELS };
