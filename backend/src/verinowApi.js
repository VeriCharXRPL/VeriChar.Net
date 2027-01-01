'use strict';

/**
 * VeriNow (VeriChar Emergency Relief branch) HTTP API: /v1/verinow/*.
 * Mirrors careApi.js architecture and reuses VeriChar's exact zero-custody XRPL escrow,
 * off-ledger cryptographic fulfillment vault, delivery proof, shipping tiers (including
 * crew_dispatch), and pre-expiry rollover engine.
 *
 * Strictly fail-closed behind evaluateVeriNowGate (VERINOW_TESTNET=enabled on Testnet;
 * closed on Mainnet and every other network; left unset in render.yaml).
 */

const { randomBytes, randomUUID, createHash, timingSafeEqual } = require('node:crypto');
const xrpl = require('xrpl');
const emailLogin = require('./emailLogin');
const { evaluateVeriNowGate } = require('./verinowGates');
const {
  APPLICANT_TYPES,
  KIND_CHARITY,
  PUBLIC_RECORD_SOURCES,
  RELIEF_CATEGORIES,
  classifyApplicantKind,
  canApplicantRequestCategory,
  validateReliefApplicant,
} = require('./verinowVerification');
const {
  validateNeedInput, presentNeed, CharityPortalError, readSessionToken, hashSessionToken,
  createSessionToken, sameHex, SESSION_TTL_SECONDS, PORTAL_PROOF_DOMAINS,
} = require('./charityPortal');
const xaman = require('./xamanSignIn');
const { encryptPrivateData, decryptPrivateData } = require('./applicationData');
const { createSlidingWindow } = require('./securityHeaders');
const {
  SHIPPING_TIERS,
  ShippingTierError,
  shippingSnapshotOf,
  snapshotForTier,
  shippingTierCatalog,
} = require('./shippingTiers');
const rolloverPrompt = require('./rolloverPrompt');
const { PROTECTED_CHARITY, protectedApplication, isProtectedCharity, publicNeedView } = require('./charityBio');

const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const UUID_RE = new RegExp('^' + UUID + '$', 'i');
const URGENCIES = Object.freeze(['immediate', 'urgent', 'recovery']);
const CREW_DEFAULT_CATEGORIES = Object.freeze([
  'linemen_power_restoration',
  'debris_removal',
  'emergency_construction_skilled_trades',
]);
const EMAIL_CHALLENGE_TTL_MS = 24 * 60 * 60 * 1000;

const ROUTES = {
  applicant: new RegExp('^/v1/verinow/applicants/(' + UUID + ')$', 'i'),
  applicantVerify: new RegExp('^/v1/verinow/applicants/(' + UUID + ')/verify$', 'i'),
  applicantVerifyEmail: new RegExp('^/v1/verinow/applicants/(' + UUID + ')/verify-email$', 'i'),
  need: new RegExp('^/v1/verinow/needs/(' + UUID + ')$', 'i'),
  needWithdraw: new RegExp('^/v1/verinow/needs/(' + UUID + ')/withdraw$', 'i'),
  needEscrow: new RegExp('^/v1/verinow/needs/(' + UUID + ')/escrow$', 'i'),
  // Pre-hooks on shared zero-custody XRPL escrow, release-key, delivery, and rollover routes.
  sharedGiftStart: new RegExp('^/v1/donor/needs/(' + UUID + ')/gifts$', 'i'),
  sharedReleaseKeys: new RegExp('^/v1/custody/needs/(' + UUID + ')/release-keys$', 'i'),
  sharedCharityHalf: /^\/v1\/custody\/release-kits\/([0-9a-f]{78})\/charity-half$/i,
  sharedProofStart: new RegExp('^/v1/deliveries/escrows/(' + UUID + ')/proofs$', 'i'),
  sharedDecision: new RegExp('^/v1/charity/deliveries/(' + UUID + ')/decision$', 'i'),
  sharedRollover: new RegExp('^/v1/donor/gifts/(' + UUID + ')/rollover$', 'i'),
};

const REGISTER_REQUIRED = ['applicantType', 'organizationName', 'jurisdiction', 'xrplAddress', 'publicRecord', 'officialEmail'];
const REGISTER_OPTIONAL = ['applicationId', 'categories', 'challengeToken'];
const VERIFY_REQUIRED = ['decision'];
const VERIFY_OPTIONAL = ['publicRecord', 'officialEmail', 'onboarding', 'sanctionsScreening', 'categories', 'reason'];
const NEED_REQUIRED = [
  'applicantId', 'reliefCategory', 'incidentName', 'jurisdiction',
  'item', 'quantity', 'unitPriceXrp', 'vendorName', 'vendorAddress',
  'description', 'listingExpiresAt', 'cancelAfterDays',
];
const NEED_OPTIONAL = [
  'incidentCode', 'urgency', 'currency', 'amountUsd', 'amountUsdCents',
  'shippingTier', 'vendorDestinationTag',
];

class VeriNowError extends Error {
  constructor(code, status = 400, extra = {}) {
    super(code);
    this.name = 'VeriNowError';
    this.code = code;
    this.status = status;
    this.extra = extra;
  }
}

const sha256Hex = (value) => createHash('sha256').update(String(value), 'utf8').digest('hex');

function timingSafeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  try {
    return timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
  } catch {
    return false;
  }
}

function safeText(value, field, max) {
  if (typeof value !== 'string') throw new VeriNowError('invalid_field', 400, { field });
  const text = value.trim();
  if (text.length < 1 || text.length > max || /[<>\u0000-\u001f]/.test(text)) {
    throw new VeriNowError('invalid_field', 400, { field });
  }
  return text;
}

function exactFields(body, required, optional = []) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new VeriNowError('invalid_body', 400);
  }
  for (const k of Object.keys(body)) {
    if (!required.includes(k) && !optional.includes(k)) {
      throw new VeriNowError('unknown_field', 400, { field: k });
    }
  }
  for (const k of required) {
    if (!Object.hasOwn(body, k)) {
      throw new VeriNowError('missing_field', 400, { field: k });
    }
  }
  return body;
}

function applicantToValidationInput(applicant) {
  const pr = applicant.publicRecord || {};
  const publicRecord = {
    source: pr.source,
    matchResult: pr.matchResult,
    recordId: pr.recordId,
    officialDomain: pr.officialDomain,
    ...(pr.sourceUrl ? { sourceUrl: pr.sourceUrl } : {}),
    ...(applicant.applicantKind === KIND_CHARITY ? {
      ein: pr.ein,
      subsectionCode: pr.subsectionCode,
      revoked: Boolean(pr.revoked),
    } : {}),
  };
  return {
    applicantType: applicant.applicantType,
    publicRecord,
    officialEmail: {
      address: applicant.officialEmail.address,
      verified: Boolean(applicant.officialEmail.verified),
      method: applicant.officialEmail.method,
    },
    onboarding: { status: applicant.onboarding.status },
    sanctionsScreening: {
      result: applicant.sanctionsScreening.result,
      screenedAt: applicant.sanctionsScreening.screenedAt,
    },
    categories: applicant.allowedCategories || [],
  };
}

function applicantView(applicant) {
  return {
    id: applicant.id,
    applicantType: applicant.applicantType,
    applicantKind: applicant.applicantKind,
    organizationName: applicant.organizationName,
    jurisdiction: applicant.jurisdiction,
    xrplAddress: applicant.xrplAddress,
    applicationId: applicant.applicationId,
    status: applicant.status,
    publicRecord: applicant.publicRecord,
    officialEmail: {
      address: applicant.officialEmail.address,
      verified: Boolean(applicant.officialEmail.verified),
      method: applicant.officialEmail.method,
      verifiedAt: applicant.officialEmail.verifiedAt,
    },
    onboarding: applicant.onboarding,
    sanctionsScreening: applicant.sanctionsScreening,
    allowedCategories: applicant.allowedCategories,
    verifiedBy: applicant.verifiedBy,
    verifiedAt: applicant.verifiedAt,
    rejectionReason: applicant.rejectionReason,
    createdAt: applicant.createdAt,
    updatedAt: applicant.updatedAt,
  };
}

function publicApplicantSummary(applicant, protectedCharity = false) {
  if (!applicant) return null;
  if (protectedCharity) {
    return {
      applicantType: applicant.applicantType,
      applicantKind: applicant.applicantKind,
      organizationName: PROTECTED_CHARITY,
      xrplAddress: applicant.xrplAddress,
      status: applicant.status,
      verifiedAt: applicant.verifiedAt,
    };
  }
  return {
    id: applicant.id,
    applicantType: applicant.applicantType,
    applicantKind: applicant.applicantKind,
    organizationName: applicant.organizationName,
    jurisdiction: applicant.jurisdiction,
    xrplAddress: applicant.xrplAddress,
    status: applicant.status,
    verifiedAt: applicant.verifiedAt,
  };
}

function createVeriNowRoutes({
  sendJson,
  readBody,
  verinowStore,
  portalStore,
  deliveryStore,
  donorStore,
  vendorStore = null,
  authenticateReviewer,
  charityAuth = null,
  screeningGate = null,
  emailSender = null,
  verifyChallenge = null,
  controlledAddresses = new Set(),
  // Same Xaman platform client and single-use wallet-proof nonces the Charity Portal sign-in uses.
  xamanClient = null,
  walletProofNonces = null,
  network,
  env = process.env,
  production = process.env.NODE_ENV === 'production' || Boolean(process.env.RENDER),
  corsOrigins = null,
  now = Date.now,
  resolveCharity = null,
  listCharityBiosForAccount = null,
}) {
  const xamanStarts = createSlidingWindow({ windowMs: 60_000, now, maxKeys: 1 });
  const XAMAN_STARTS_PER_MINUTE = 20;
  const VERINOW_XAMAN_SCOPE = 'verinow_relief';
  const err = (response, status, code, extra = {}) => sendJson(response, status, { error: code, ...extra });

  function methodNotAllowed(response, allow) {
    response.setHeader('allow', allow);
    return err(response, 405, 'method_not_allowed');
  }

  function requireGate(response) {
    const g = evaluateVeriNowGate(env, network);
    if (!g.allowed) {
      err(response, g.code, g.reason, g.blockers ? { blockers: g.blockers } : {});
      return null;
    }
    return g;
  }

  async function readJson(request, response) {
    const ct = String(request.headers['content-type'] || '').toLowerCase();
    if (!ct.startsWith('application/json')) {
      err(response, 415, 'unsupported_media_type');
      return null;
    }
    try {
      const body = await readBody(request);
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        err(response, 400, 'invalid_body');
        return null;
      }
      return body;
    } catch (error) {
      if (error && error.name === 'JsonDepthError') throw error;
      err(response, error && error.status === 413 ? 413 : 400, error && error.status === 413 ? 'payload_too_large' : 'invalid_json');
      return null;
    }
  }

  function requireReviewer(request, response) {
    const principal = typeof authenticateReviewer === 'function' ? authenticateReviewer(request) : null;
    if (!principal) { err(response, 401, 'unauthorized'); return null; }
    if (!Array.isArray(principal.scopes) || !principal.scopes.includes('applications:review')) {
      err(response, 403, 'insufficient_scope');
      return null;
    }
    return principal;
  }

  /**
   * Wallet session for a VeriNow relief applicant. Reads the same hashed bearer session the
   * charity portal issues, without requiring the linked application to be kind 'charity'.
   * The caller still requires the session wallet to be the applicant's own wallet.
   */
  async function resolveApplicantWalletSession(request, response) {
    const token = readSessionToken(request, { production, corsOrigins });
    if (!token) {
      err(response, 401, 'unauthorized');
      return null;
    }
    const session = portalStore && typeof portalStore.getSession === 'function'
      ? await portalStore.getSession(hashSessionToken(token), now())
      : null;
    if (!session) {
      err(response, 401, 'session_expired_or_invalid');
      return null;
    }
    // Listing and withdrawing a relief need is a wallet action.
    if (session.authMethod === 'email') {
      err(response, 403, 'wallet_signature_required');
      return null;
    }
    return { session };
  }

  const EMAIL_SEND_WINDOW_MS = 15 * 60 * 1000;
  const EMAIL_MAX_SENDS_PER_WINDOW = 3;
  const emailSendTimestamps = new Map();
  function allowEmailSend(emailHash, nowMs) {
    const cutoff = nowMs - EMAIL_SEND_WINDOW_MS;
    const prev = (emailSendTimestamps.get(emailHash) || []).filter((t) => t > cutoff);
    if (prev.length >= EMAIL_MAX_SENDS_PER_WINDOW) {
      emailSendTimestamps.set(emailHash, prev);
      return false;
    }
    prev.push(nowMs);
    emailSendTimestamps.set(emailHash, prev);
    return true;
  }

  async function authenticateCallerFirst(request, response) {
    const principal = typeof authenticateReviewer === 'function' ? authenticateReviewer(request) : null;
    if (principal && Array.isArray(principal.scopes) && principal.scopes.includes('applications:review')) {
      return { kind: 'reviewer', principal };
    }
    if (request.headers['x-charity-session']) {
      const ctx = await resolveApplicantWalletSession(request, response);
      if (!ctx) return null;
      return { kind: 'applicant', ctx };
    }
    err(response, 401, 'unauthorized');
    return null;
  }

  async function requireReviewerOrApplicantWallet(request, response, applicant) {
    const principal = typeof authenticateReviewer === 'function' ? authenticateReviewer(request) : null;
    if (principal && Array.isArray(principal.scopes) && principal.scopes.includes('applications:review')) {
      return { kind: 'reviewer', actor: { account: applicant.xrplAddress, method: 'reviewer' }, principal };
    }
    if (request.headers['x-charity-session']) {
      // Resolve the wallet session here instead of through the charity portal's requireSession:
      // that helper only accepts applications of kind 'charity', so a verified relief applicant's
      // own session (anchor application kind 'verinow_relief') could never pass. Charity routes
      // keep their own kind check unchanged.
      const ctx = await resolveApplicantWalletSession(request, response);
      if (!ctx) return null;
      if (ctx.session.address !== applicant.xrplAddress) {
        err(response, 403, 'wrong_wallet', { expected: applicant.xrplAddress });
        return null;
      }
      return { kind: 'applicant', actor: { account: ctx.session.address, method: ctx.session.authMethod || 'wallet' }, ctx };
    }
    err(response, 401, 'unauthorized');
    return null;
  }

  /** Fail-closed OFAC / SAM screening wrapper. */
  async function runScreening(response, { address, name, hitError }) {
    if (!screeningGate || typeof screeningGate.check !== 'function') {
      err(response, 503, 'screening_unavailable', { datasets: ['ofac_sdn'] });
      return false;
    }
    const result = await screeningGate.check({ vendorAddress: address, vendorName: name });
    if (result && result.ok) return true;
    const status = (result && result.status) || 503;
    const code = status === 403 ? hitError : ((result && result.error) || 'screening_unavailable');
    err(response, status, code, {
      ...(result && result.datasets ? { datasets: result.datasets } : {}),
      ...(result && result.list ? { list: result.list } : {}),
    });
    return false;
  }

  function defaultTierForCategory(category) {
    return CREW_DEFAULT_CATEGORIES.includes(category) ? 'crew_dispatch' : 'domestic_express';
  }

  async function rolloverSubmittedFor(needId) {
    if (!deliveryStore || typeof deliveryStore.listEventsForNeeds !== 'function') return new Set();
    const events = await deliveryStore.listEventsForNeeds([needId]);
    const ids = new Set();
    for (const ev of events) {
      if (ev.action === 'escrow_rollover_prepared' && ev.details && ev.details.rolledOverFromEscrowId) {
        ids.add(ev.details.rolledOverFromEscrowId);
      }
    }
    return ids;
  }

  async function escrowSummaryForNeed(needId, nowMs, need = null) {
    const keys = donorStore ? await donorStore.getReleaseKeys(needId) : { vendor: null, charity: null };
    const escrows = deliveryStore ? await deliveryStore.listEscrowsForNeeds([needId]) : [];
    const liveEscrow = escrows.find((e) => e.status === 'funded' || e.status === 'released') || escrows[0] || null;
    let latestProof = null;
    let shipment = null;
    let rollover = null;
    let shipping = null;
    if (liveEscrow) {
      const proofs = typeof deliveryStore.listProofsForEscrows === 'function'
        ? await deliveryStore.listProofsForEscrows([liveEscrow.id]) : [];
      latestProof = proofs[proofs.length - 1] || null;
      shipment = vendorStore && typeof vendorStore.getShipment === 'function'
        ? await vendorStore.getShipment(liveEscrow.id) : null;
      const submitted = await rolloverSubmittedFor(needId);
      const snap = liveEscrow.shippingTier && Number.isInteger(liveEscrow.shippingCutoffSeconds)
        ? shippingSnapshotOf(liveEscrow)
        : shippingSnapshotOf(need);
      shipping = {
        shippingTier: snap.shippingTier,
        shippingCutoffSeconds: snap.shippingCutoffSeconds,
        delay: rolloverPrompt.presentDelay(shipment),
      };
      rollover = rolloverPrompt.evaluateRolloverPrompt({
        escrow: { ...liveEscrow, shippingTier: snap.shippingTier, shippingCutoffSeconds: snap.shippingCutoffSeconds },
        shipment,
        charityConfirmed: Boolean(latestProof && latestProof.status === 'confirmed'),
        nowMs,
        rolloverSubmitted: submitted.has(liveEscrow.id),
      });
    }
    return {
      releaseKeysReady: Boolean(keys && keys.vendor && keys.charity),
      releaseKeys: {
        vendor: keys && keys.vendor ? { keyId: keys.vendor.keyId, signerAddress: keys.vendor.signerAddress } : null,
        applicant: keys && keys.charity ? { keyId: keys.charity.keyId, signerAddress: keys.charity.signerAddress } : null,
      },
      escrow: liveEscrow ? {
        id: liveEscrow.id,
        status: liveEscrow.status,
        owner: liveEscrow.owner,
        sequence: liveEscrow.sequence,
        condition: liveEscrow.condition,
        destination: liveEscrow.destination,
        destinationTag: liveEscrow.destinationTag,
        amountDrops: String(liveEscrow.amountDrops),
        cancelAfter: liveEscrow.cancelAfter,
        createTxHash: liveEscrow.createTxHash,
        closeTxHash: liveEscrow.closeTxHash || null,
      } : null,
      latestProof: latestProof ? {
        id: latestProof.id,
        status: latestProof.status,
        bundleHash: latestProof.bundleHash,
        submittedAt: latestProof.submittedAt || null,
        decidedAt: latestProof.decidedAt || null,
      } : null,
      shipping,
      rolloverPrompt: rollover,
    };
  }

  async function reliefNeedView(reliefNeed, need, applicant, nowMs) {
    const base = presentNeed(need, { nowMs });
    let protectedCharity = typeof resolveCharity !== 'function';
    if (!protectedCharity) {
      const ids = [...new Set([need.applicationId, applicant && applicant.applicationId].filter(Boolean))];
      for (const id of ids) {
        if (protectedApplication(await resolveCharity(id))) protectedCharity = true;
      }
      if (!protectedCharity && applicant && applicant.xrplAddress && typeof listCharityBiosForAccount === 'function') {
        const bios = await listCharityBiosForAccount(applicant.xrplAddress);
        protectedCharity = bios.some(isProtectedCharity);
      }
    }
    const snap = shippingSnapshotOf(need);
    const escrowState = await escrowSummaryForNeed(need.id, nowMs, need);
    const needApplicationBio = protectedCharity && typeof resolveCharity === 'function'
      ? await (async () => {
        const app = await resolveCharity(need.applicationId);
        return app && (app.public_bio || app.bio);
      })() : null;
    return {
      ...publicNeedView(base, protectedCharity, needApplicationBio, need),
      shippingTier: snap.shippingTier,
      shippingCutoffSeconds: snap.shippingCutoffSeconds,
      reliefCategory: reliefNeed.reliefCategory,
      incidentName: reliefNeed.incidentName,
      incidentCode: reliefNeed.incidentCode,
      ...(protectedCharity ? {} : { jurisdiction: reliefNeed.jurisdiction }),
      urgency: reliefNeed.urgency,
      applicant: publicApplicantSummary(applicant, protectedCharity),
      ...escrowState,
    };
  }

  function sharedEndpointsFor(needId, escrowId = null, condition = null) {
    return {
      registerReleaseKeys: '/v1/custody/needs/' + needId + '/release-keys',
      startGift: '/v1/donor/needs/' + needId + '/gifts',
      finishGift: '/v1/donor/gifts/:requestId/finish',
      rolloverGift: '/v1/donor/gifts/:requestId/rollover',
      releaseKit: '/v1/custody/release-kits/' + (condition || ':condition'),
      applicantHalf: '/v1/custody/release-kits/' + (condition || ':condition') + '/charity-half',
      linkEscrow: '/v1/deliveries/needs/' + needId + '/escrows',
      submitProof: '/v1/deliveries/escrows/' + (escrowId || ':escrowId') + '/proofs',
      confirmDelivery: '/v1/charity/deliveries/:proofId/decision',
      attachShipment: '/v1/vendor/escrows/' + (escrowId || ':escrowId') + '/shipment',
      flagTransitDelay: '/v1/vendor/escrows/' + (escrowId || ':escrowId') + '/delay',
    };
  }

  /** Shared-route pre-hook: ensures any VeriNow relief need stays gated and verified. */
  async function guardSharedReliefNeed(response, needId) {
    if (!(await verinowStore.isReliefNeed(needId))) return false;
    if (!requireGate(response)) return true;
    const relief = await verinowStore.getReliefNeed(needId);
    const applicant = relief ? await verinowStore.getApplicant(relief.applicantId) : null;
    if (!applicant || applicant.status !== 'verified') {
      err(response, 403, 'applicant_not_verified');
      return true;
    }
    const check = validateReliefApplicant(applicantToValidationInput(applicant), { now: now() });
    if (!check.valid) {
      err(response, 403, 'applicant_verification_invalid', { errors: check.errors });
      return true;
    }
    return false;
  }


  // --- Xaman wallet sign-in (same SignIn payload, request secret, and session store as the Charity Portal) ---

  const UUID_ONLY = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const HEX64 = /^[0-9a-f]{64}$/i;

  function xamanReady() {
    return Boolean(xamanClient && walletProofNonces && portalStore && typeof portalStore.createXamanRequest === 'function');
  }

  async function handleXamanStart(request, response) {
    if (!xamanReady()) return err(response, 503, 'xaman_unavailable');
    const body = await readJson(request, response);
    if (!body) return undefined;
    exactFields(body, [], []);
    if (!xamanStarts.hit('xaman', XAMAN_STARTS_PER_MINUTE).allowed) {
      response.setHeader('retry-after', '60');
      return err(response, 429, 'xaman_busy');
    }
    const nowMs = now();
    const nonce = randomBytes(32).toString('hex');
    const issuedAt = new Date(nowMs).toISOString();
    const expiresAt = new Date(nowMs + xaman.SIGNIN_TTL_SECONDS * 1000).toISOString();
    const message = xaman.signInMessage({ domain: PORTAL_PROOF_DOMAINS[0], nonce, issuedAt, expiresAt });
    const messageHash = xaman.signInMessageHash(message);
    const requestId = randomUUID();
    const requestSecret = randomBytes(32).toString('hex');
    let created;
    try {
      await walletProofNonces.issue({ nonce, challengeHash: messageHash, expiresAt });
      created = await xamanClient.createSignIn({ message });
      // The shared request table keeps an encrypted field; VeriNow stores only a scope marker there.
      const scope = encryptPrivateData({ scope: VERINOW_XAMAN_SCOPE });
      await portalStore.createXamanRequest({
        id: requestId,
        secretHash: sha256Hex(requestSecret),
        payloadUuid: created.uuid,
        nonce,
        messageHash,
        issuedAt,
        expiresAt,
        ein: { data: scope.data, nonce: scope.nonce, authTag: scope.authTag },
      });
    } catch (error) {
      if (created && xamanClient.cancelPayload) await xamanClient.cancelPayload(created.uuid);
      console.error('VeriNow Xaman sign-in could not start (' + (error && error.code ? error.code : 'error') + ').');
      return err(response, 503, 'xaman_unavailable');
    }
    return sendJson(response, 201, {
      requestId,
      requestSecret,
      signUrl: created.signUrl,
      qrUrl: created.qrUrl,
      websocketUrl: created.websocketUrl,
      expiresAt,
      openWithinSeconds: xaman.PAYLOAD_EXPIRE_MINUTES * 60,
    });
  }

  async function handleXamanPoll(request, response, requestId) {
    if (!xamanReady()) return err(response, 503, 'xaman_unavailable');
    const body = await readJson(request, response);
    if (!body) return undefined;
    exactFields(body, ['requestSecret'], []);
    const requestSecret = typeof body.requestSecret === 'string' ? body.requestSecret.toLowerCase() : '';
    if (!UUID_ONLY.test(requestId) || !HEX64.test(requestSecret)) return err(response, 400, 'invalid_request');
    const record = await portalStore.getXamanRequest(requestId.toLowerCase());
    if (!record || !sameHex(record.secretHash, sha256Hex(requestSecret))) {
      return err(response, 404, 'xaman_request_not_found');
    }
    try {
      const scope = decryptPrivateData({
        private_data: record.ein.data, private_nonce: record.ein.nonce, private_auth_tag: record.ein.authTag,
      });
      if (!scope || scope.scope !== VERINOW_XAMAN_SCOPE) return err(response, 404, 'xaman_request_not_found');
    } catch {
      return err(response, 404, 'xaman_request_not_found');
    }
    if (record.consumedAt) return err(response, 409, 'xaman_request_used', { outcome: record.outcome });
    const nowMs = now();
    if (Date.parse(record.expiresAt) <= nowMs) {
      await portalStore.finishXamanRequest(record.id, 'expired', nowMs);
      return err(response, 410, 'xaman_expired');
    }
    const message = xaman.signInMessage({
      domain: PORTAL_PROOF_DOMAINS[0], nonce: record.nonce, issuedAt: record.issuedAt, expiresAt: record.expiresAt,
    });
    if (!sameHex(xaman.signInMessageHash(message), record.messageHash)) return err(response, 503, 'verinow_unavailable');
    let payload;
    try {
      payload = await xamanClient.getPayload(String(record.payloadUuid).toLowerCase());
    } catch {
      return err(response, 503, 'xaman_unavailable');
    }
    const result = xaman.verifySignedSignIn(payload, { payloadUuid: String(record.payloadUuid).toLowerCase(), message });
    if (result.state === 'pending') return sendJson(response, 202, { status: 'pending' });
    if (result.state === 'expired') {
      await portalStore.finishXamanRequest(record.id, 'expired', nowMs);
      return err(response, 410, 'xaman_expired');
    }
    if (result.state === 'rejected') {
      await portalStore.finishXamanRequest(record.id, 'rejected', nowMs);
      return err(response, 401, 'xaman_rejected');
    }
    if (result.state !== 'signed') {
      await portalStore.finishXamanRequest(record.id, 'invalid', nowMs);
      return err(response, 401, 'wallet_proof_failed', { reason: result.reason });
    }

    // Only a verified relief applicant whose own wallet signed can get a session.
    const applicant = typeof verinowStore.getApplicantByAddress === 'function'
      ? await verinowStore.getApplicantByAddress(result.address) : null;
    if (!applicant) {
      await portalStore.finishXamanRequest(record.id, 'not_linked', nowMs);
      return err(response, 403, 'wallet_not_linked');
    }
    if (applicant.status !== 'verified') {
      await portalStore.finishXamanRequest(record.id, 'not_linked', nowMs);
      return err(response, 403, 'applicant_not_verified');
    }
    if (!(await portalStore.finishXamanRequest(record.id, 'signed', nowMs))) {
      return err(response, 409, 'xaman_request_used');
    }
    let consumed;
    try {
      consumed = await walletProofNonces.consume({ nonce: record.nonce, challengeHash: record.messageHash, nowMs });
    } catch {
      return err(response, 503, 'wallet_proof_unavailable');
    }
    if (!consumed.ok) return err(response, 401, 'wallet_proof_failed', { reason: consumed.reason });

    const applicationId = await verinowStore.ensureAnchorApplication(applicant, nowMs);
    const token = createSessionToken();
    const expiresAt = new Date(nowMs + SESSION_TTL_SECONDS * 1000).toISOString();
    try {
      await portalStore.createSession({
        tokenHash: hashSessionToken(token),
        applicationId,
        address: applicant.xrplAddress,
        expiresAt,
        authMethod: 'wallet',
      });
    } catch {
      return err(response, 503, 'verinow_unavailable');
    }
    return sendJson(response, 201, {
      network,
      session: { token, expiresAt, address: applicant.xrplAddress, authMethod: 'wallet' },
      applicant: { id: applicant.id, status: applicant.status, organizationName: applicant.organizationName },
    });
  }

  async function handleLogout(request, response) {
    const token = readSessionToken(request, { production, corsOrigins });
    if (!token) return err(response, 401, 'unauthorized');
    try {
      await portalStore.revokeSession(hashSessionToken(token), now());
    } catch {
      return err(response, 503, 'verinow_unavailable');
    }
    return sendJson(response, 200, { network, signedOut: true });
  }

  // --- Route handlers ---

  async function handleStatus(response) {
    return sendJson(response, 200, {
      network,
      wing: 'emergencyRelief',
      gate: { allowed: true, reason: 'open' },
      applicantTypes: Object.values(APPLICANT_TYPES),
      reliefCategories: [...RELIEF_CATEGORIES],
      publicRecordSources: {
        government: [...PUBLIC_RECORD_SOURCES.government],
        charity: [...PUBLIC_RECORD_SOURCES.charity],
      },
      shippingTiers: shippingTierCatalog(),
      defaultShippingTier: 'crew_dispatch',
      invariants: {
        zeroCustody: true,
        platformFeePercent: 0,
        releaseConditionPool: false,
        perNeedEscrow: true,
      },
    });
  }

  async function handleRegisterApplicant(request, response) {
    const body = await readJson(request, response);
    if (!body) return undefined;
    exactFields(body, REGISTER_REQUIRED, REGISTER_OPTIONAL);
    if (typeof verifyChallenge === 'function') {
      let human;
      try {
        human = await verifyChallenge(body.challengeToken);
      } catch {
        return err(response, 503, 'security_check_unavailable');
      }
      if (!human) return err(response, 403, 'security_check_failed');
    }

    const applicantType = typeof body.applicantType === 'string' ? body.applicantType.trim().toLowerCase() : '';
    const applicantKind = classifyApplicantKind(applicantType);
    if (!applicantKind) return err(response, 400, 'unknown_applicant_type', { field: 'applicantType' });

    const organizationName = safeText(body.organizationName, 'organizationName', 160);
    const jurisdiction = safeText(body.jurisdiction, 'jurisdiction', 120);
    const xrplAddress = typeof body.xrplAddress === 'string' ? body.xrplAddress.trim() : '';
    if (!xrpl.isValidClassicAddress(xrplAddress)) {
      return err(response, 400, 'invalid_xrpl_address', { field: 'xrplAddress' });
    }
    if (controlledAddresses.has(xrplAddress)) {
      return err(response, 403, 'custodial_address_rejected');
    }

    let applicationId = null;
    if (body.applicationId !== undefined && body.applicationId !== null) {
      if (typeof body.applicationId !== 'string' || !UUID_RE.test(body.applicationId)) {
        return err(response, 400, 'invalid_application_id', { field: 'applicationId' });
      }
      applicationId = body.applicationId.toLowerCase();
    }

    const pr = body.publicRecord;
    if (!pr || typeof pr !== 'object' || Array.isArray(pr)) {
      return err(response, 400, 'invalid_public_record', { field: 'publicRecord' });
    }
    const allowedSources = PUBLIC_RECORD_SOURCES[applicantKind];
    const prSource = typeof pr.source === 'string' ? pr.source.trim().toLowerCase() : '';
    if (!allowedSources.includes(prSource)) {
      return err(response, 400, 'public_record_source_not_allowed', { field: 'publicRecord.source' });
    }
    const prRecordId = safeText(pr.recordId, 'publicRecord.recordId', 64);
    const prOfficialDomain = safeText(pr.officialDomain, 'publicRecord.officialDomain', 253).toLowerCase();
    const prSourceUrl = pr.sourceUrl ? safeText(pr.sourceUrl, 'publicRecord.sourceUrl', 500) : null;

    const oe = body.officialEmail;
    if (!oe || typeof oe !== 'object' || Array.isArray(oe)) {
      return err(response, 400, 'invalid_official_email', { field: 'officialEmail' });
    }
    const emailAddress = emailLogin.normalizeEmail(oe.address);
    if (!emailAddress) return err(response, 400, 'invalid_email', { field: 'officialEmail.address' });

    let allowedCategories = [...RELIEF_CATEGORIES];
    if (body.categories !== undefined) {
      if (!Array.isArray(body.categories) || body.categories.length === 0) {
        return err(response, 400, 'categories_invalid', { field: 'categories' });
      }
      const normalized = [];
      for (const c of body.categories) {
        const verdict = canApplicantRequestCategory(applicantType, c);
        if (!verdict.allowed) return err(response, 400, verdict.reason, { field: 'categories' });
        normalized.push(String(c).trim().toLowerCase());
      }
      allowedCategories = [...new Set(normalized)];
    }

    // Fail-closed OFAC / SAM screening before persisting.
    if (!(await runScreening(response, { address: xrplAddress, name: organizationName, hitError: 'applicant_screening_hit' }))) {
      return undefined;
    }

    const nowMs = now();
    const challengeCode = randomBytes(18).toString('base64url');
    const challengeHash = sha256Hex(challengeCode);
    const challengeExpiresAt = new Date(nowMs + EMAIL_CHALLENGE_TTL_MS).toISOString();

    const record = {
      id: randomUUID(),
      applicantType,
      applicantKind,
      organizationName,
      jurisdiction,
      xrplAddress,
      applicationId,
      status: 'pending',
      publicRecord: {
        source: prSource,
        matchResult: 'pending',
        recordId: prRecordId,
        officialDomain: prOfficialDomain,
        ...(prSourceUrl ? { sourceUrl: prSourceUrl } : {}),
        ...(applicantKind === KIND_CHARITY ? {
          ein: typeof pr.ein === 'string' ? pr.ein.trim() : null,
          subsectionCode: typeof pr.subsectionCode === 'string' ? pr.subsectionCode.trim() : null,
          revoked: Boolean(pr.revoked),
        } : {}),
      },
      officialEmail: {
        address: emailAddress,
        verified: false,
        method: null,
        verifiedAt: null,
      },
      emailChallengeHash: challengeHash,
      emailChallengeExpiresAt: challengeExpiresAt,
      onboarding: { status: 'incomplete' },
      sanctionsScreening: {
        result: 'clear',
        screenedAt: new Date(nowMs).toISOString(),
      },
      allowedCategories,
    };

    const saved = await verinowStore.createApplicant(record, nowMs);
    if (saved.conflict) return err(response, 409, saved.conflict);

    if (emailSender && typeof emailSender.send === 'function') {
      if (!allowEmailSend(sha256Hex(emailAddress), nowMs)) {
        return err(response, 429, 'too_many_codes');
      }
      try {
        await emailSender.send({
          to: emailAddress,
          subject: 'VeriNow official email verification',
          text: 'Your VeriNow verification code is: ' + challengeCode + ' (expires in 24 hours).',
        });
      } catch {
        // Delivery failure leaves officialEmail.verified = false; applicant remains unverified (fail closed).
      }
    }

    const verification = validateReliefApplicant(applicantToValidationInput(saved), { now: nowMs });
    return sendJson(response, 201, {
      network,
      applicant: applicantView(saved),
      verification,
      emailChallengeIssued: true,
    });
  }

  async function handleVerifyEmail(request, response, applicantId) {
    const body = await readJson(request, response);
    if (!body) return undefined;
    exactFields(body, ['code']);
    const code = safeText(body.code, 'code', 128);
    const applicant = await verinowStore.getApplicant(applicantId);
    if (!applicant) return err(response, 404, 'applicant_not_found');
    const nowMs = now();
    if (!applicant.emailChallengeHash || !applicant.emailChallengeExpiresAt || Date.parse(applicant.emailChallengeExpiresAt) <= nowMs) {
      return err(response, 409, 'email_challenge_expired');
    }
    if (!timingSafeHexEqual(sha256Hex(code), applicant.emailChallengeHash)) {
      return err(response, 403, 'invalid_email_challenge');
    }
    const updated = await verinowStore.updateApplicant(applicantId, {
      officialEmail: {
        address: applicant.officialEmail.address,
        verified: true,
        method: 'challenge_response',
        verifiedAt: new Date(nowMs).toISOString(),
      },
      emailChallengeHash: null,
      emailChallengeExpiresAt: null,
    }, nowMs);
    const verification = validateReliefApplicant(applicantToValidationInput(updated), { now: nowMs });
    return sendJson(response, 200, { network, applicant: applicantView(updated), verification });
  }

  async function handleListApplicants(request, response, url) {
    if (!requireReviewer(request, response)) return undefined;
    const status = url.searchParams.get('status') || null;
    if (status && !['pending', 'verified', 'rejected', 'suspended'].includes(status)) {
      return err(response, 400, 'invalid_status');
    }
    const list = await verinowStore.listApplicants({ status });
    return sendJson(response, 200, { network, applicants: list.map(applicantView) });
  }

  async function handleGetApplicant(request, response, applicantId) {
    if (!requireReviewer(request, response)) return undefined;
    const applicant = await verinowStore.getApplicant(applicantId);
    if (!applicant) return err(response, 404, 'applicant_not_found');
    const verification = validateReliefApplicant(applicantToValidationInput(applicant), { now: now() });
    return sendJson(response, 200, { network, applicant: applicantView(applicant), verification });
  }

  async function handleVerifyApplicant(request, response, applicantId) {
    const principal = requireReviewer(request, response);
    if (!principal) return undefined;
    const body = await readJson(request, response);
    if (!body) return undefined;
    exactFields(body, VERIFY_REQUIRED, VERIFY_OPTIONAL);

    const decision = body.decision;
    if (!['verify', 'reject', 'suspend'].includes(decision)) {
      return err(response, 400, 'invalid_decision', { field: 'decision' });
    }

    const applicant = await verinowStore.getApplicant(applicantId);
    if (!applicant) return err(response, 404, 'applicant_not_found');
    const nowMs = now();

    if (decision === 'reject' || decision === 'suspend') {
      const reason = safeText(body.reason, 'reason', 280);
      const updated = await verinowStore.updateApplicant(applicantId, {
        status: decision === 'reject' ? 'rejected' : 'suspended',
        rejectionReason: reason,
        verifiedBy: principal.tenantId,
      }, nowMs);
      const verification = validateReliefApplicant(applicantToValidationInput(updated), { now: nowMs });
      return sendJson(response, 200, { network, applicant: applicantView(updated), verification });
    }

    // Live OFAC / SAM screening before verification.
    if (!(await runScreening(response, { address: applicant.xrplAddress, name: applicant.organizationName, hitError: 'applicant_screening_hit' }))) {
      return undefined;
    }

    const mergedPublicRecord = body.publicRecord && typeof body.publicRecord === 'object' && !Array.isArray(body.publicRecord)
      ? { ...applicant.publicRecord, ...body.publicRecord }
      : applicant.publicRecord;
    const mergedEmail = body.officialEmail && typeof body.officialEmail === 'object' && !Array.isArray(body.officialEmail)
      ? {
        ...applicant.officialEmail,
        ...body.officialEmail,
        verifiedAt: body.officialEmail.verified ? (applicant.officialEmail.verifiedAt || new Date(nowMs).toISOString()) : null,
      }
      : applicant.officialEmail;
    const mergedOnboarding = body.onboarding && typeof body.onboarding === 'object' && !Array.isArray(body.onboarding)
      ? { status: body.onboarding.status }
      : applicant.onboarding;
    const mergedScreening = body.sanctionsScreening && typeof body.sanctionsScreening === 'object' && !Array.isArray(body.sanctionsScreening)
      ? { result: body.sanctionsScreening.result, screenedAt: body.sanctionsScreening.screenedAt }
      : { result: 'clear', screenedAt: new Date(nowMs).toISOString() };
    const mergedCategories = Array.isArray(body.categories) ? body.categories : applicant.allowedCategories;

    const candidate = {
      ...applicant,
      publicRecord: mergedPublicRecord,
      officialEmail: mergedEmail,
      onboarding: mergedOnboarding,
      sanctionsScreening: mergedScreening,
      allowedCategories: mergedCategories,
    };
    const verification = validateReliefApplicant(applicantToValidationInput(candidate), { now: nowMs });
    if (!verification.valid) {
      return err(response, 422, 'applicant_verification_failed', {
        errors: verification.errors,
        requirements: verification.requirements,
      });
    }

    const anchorAppId = await verinowStore.ensureAnchorApplication(candidate, nowMs);
    const updated = await verinowStore.updateApplicant(applicantId, {
      status: 'verified',
      applicationId: anchorAppId,
      publicRecord: mergedPublicRecord,
      officialEmail: mergedEmail,
      onboarding: mergedOnboarding,
      sanctionsScreening: mergedScreening,
      allowedCategories: mergedCategories,
      verifiedBy: principal.tenantId,
      verifiedAt: new Date(nowMs).toISOString(),
      rejectionReason: null,
    }, nowMs);

    return sendJson(response, 200, { network, applicant: applicantView(updated), verification });
  }

  async function handleCreateNeed(request, response) {
    const body = await readJson(request, response);
    if (!body) return undefined;
    exactFields(body, NEED_REQUIRED, NEED_OPTIONAL);

    if (typeof body.applicantId !== 'string' || !UUID_RE.test(body.applicantId)) {
      return err(response, 400, 'invalid_applicant_id', { field: 'applicantId' });
    }
    const applicant = await verinowStore.getApplicant(body.applicantId.toLowerCase());
    if (!applicant) return err(response, 404, 'applicant_not_found');

    const auth = await requireReviewerOrApplicantWallet(request, response, applicant);
    if (!auth) return undefined;

    if (applicant.status !== 'verified') {
      return err(response, 403, 'applicant_not_verified');
    }

    const nowMs = now();
    const verification = validateReliefApplicant(applicantToValidationInput(applicant), { now: nowMs });
    if (!verification.valid) {
      return err(response, 403, 'applicant_verification_invalid', { errors: verification.errors });
    }

    const reliefCategory = typeof body.reliefCategory === 'string' ? body.reliefCategory.trim().toLowerCase() : '';
    const catVerdict = canApplicantRequestCategory(applicant.applicantType, reliefCategory);
    if (!catVerdict.allowed) {
      return err(response, 400, catVerdict.reason, { field: 'reliefCategory' });
    }
    if (!applicant.allowedCategories.includes(reliefCategory)) {
      return err(response, 403, 'category_not_allowed', { field: 'reliefCategory' });
    }

    const incidentName = safeText(body.incidentName, 'incidentName', 160);
    const incidentCode = body.incidentCode !== undefined && body.incidentCode !== null && body.incidentCode !== ''
      ? safeText(body.incidentCode, 'incidentCode', 64) : null;
    const jurisdiction = safeText(body.jurisdiction, 'jurisdiction', 120);
    const urgency = body.urgency === undefined ? 'immediate' : String(body.urgency).trim().toLowerCase();
    if (!URGENCIES.includes(urgency)) {
      return err(response, 400, 'invalid_urgency', { field: 'urgency' });
    }

    const shippingTier = body.shippingTier === undefined || body.shippingTier === null || body.shippingTier === ''
      ? defaultTierForCategory(reliefCategory)
      : body.shippingTier;

    const needFields = validateNeedInput({
      item: body.item,
      quantity: body.quantity,
      unitPriceXrp: body.unitPriceXrp,
      currency: body.currency || 'XRP',
      vendorName: body.vendorName,
      vendorAddress: body.vendorAddress,
      ...(body.vendorDestinationTag !== undefined ? { vendorDestinationTag: body.vendorDestinationTag } : {}),
      description: body.description,
      listingExpiresAt: body.listingExpiresAt,
      cancelAfterDays: body.cancelAfterDays,
      ...(body.amountUsd !== undefined ? { amountUsd: body.amountUsd } : {}),
      ...(body.amountUsdCents !== undefined ? { amountUsdCents: body.amountUsdCents } : {}),
      shippingTier,
    }, { nowMs, charityAddress: applicant.xrplAddress, controlledAddresses });

    const shippingSnap = snapshotForTier(needFields.shippingTier);
    const tierSpec = SHIPPING_TIERS[shippingSnap.shippingTier];
    if (tierSpec && needFields.cancelAfterDays * 86400 < tierSpec.minCancelAfterSeconds) {
      return err(response, 400, 'cancel_after_too_short_for_shipping_tier', {
        field: 'cancelAfterDays',
        shippingTier: tierSpec.id,
        minCancelAfterDays: Math.ceil(tierSpec.minCancelAfterSeconds / 86400),
      });
    }

    // Fail-closed OFAC / SAM screening on both applicant and named relief vendor.
    if (!(await runScreening(response, { address: applicant.xrplAddress, name: applicant.organizationName, hitError: 'applicant_screening_hit' }))) {
      return undefined;
    }
    if (!(await runScreening(response, { address: needFields.vendorAddress, name: needFields.vendorName, hitError: 'vendor_screening_hit' }))) {
      return undefined;
    }

    const applicationId = await verinowStore.ensureAnchorApplication(applicant, nowMs);
    const needId = randomUUID();
    const draft = await portalStore.createNeed({ ...needFields, ...shippingSnap, id: needId, applicationId }, auth.actor, { maxDrafts: 50, draft: true, nowMs });
    if (draft.limit) return err(response, 409, 'draft_limit');

    const reliefNeed = await verinowStore.createReliefNeed({
      needId,
      applicantId: applicant.id,
      reliefCategory,
      incidentName,
      incidentCode,
      jurisdiction,
      urgency,
    }, nowMs);
    if (reliefNeed.conflict) {
      await portalStore.withdrawNeed(needId, applicationId, auth.actor, nowMs);
      return err(response, 409, reliefNeed.conflict);
    }

    const published = await portalStore.publishNeed(needId, applicationId, auth.actor, { maxOpen: 50, nowMs });
    if (!published || published.limit || published.conflict) {
      await portalStore.withdrawNeed(needId, applicationId, auth.actor, nowMs);
      return err(response, 409, published && published.limit ? 'open_need_limit' : 'need_not_published');
    }

    const view = await reliefNeedView(reliefNeed, published, applicant, nowMs);
    return sendJson(response, 201, {
      network,
      need: view,
      sharedEndpoints: sharedEndpointsFor(needId),
    });
  }

  async function handleListNeeds(response, url) {
    const category = url.searchParams.get('category') || null;
    const applicantId = url.searchParams.get('applicantId') || null;
    const urgency = url.searchParams.get('urgency') || null;
    if (category && !RELIEF_CATEGORIES.includes(category)) return err(response, 400, 'unknown_relief_category');
    if (applicantId && !UUID_RE.test(applicantId)) return err(response, 400, 'invalid_applicant_id');
    if (urgency && !URGENCIES.includes(urgency)) return err(response, 400, 'invalid_urgency');

    const nowMs = now();
    const rows = await verinowStore.listReliefNeeds({
      applicantId: applicantId ? applicantId.toLowerCase() : null,
      reliefCategory: category,
      urgency,
    });
    const out = [];
    for (const r of rows) {
      const [need, applicant] = await Promise.all([
        portalStore.getNeed(r.needId),
        verinowStore.getApplicant(r.applicantId),
      ]);
      if (!need || need.status !== 'open' || Date.parse(need.listingExpiresAt) <= nowMs) continue;
      if (!applicant || applicant.status !== 'verified') continue;
      out.push(await reliefNeedView(r, need, applicant, nowMs));
    }
    return sendJson(response, 200, { network, needs: out });
  }

  async function handleGetNeed(response, needId) {
    const relief = await verinowStore.getReliefNeed(needId);
    if (!relief) return err(response, 404, 'relief_need_not_found');
    const [need, applicant] = await Promise.all([
      portalStore.getNeed(needId),
      verinowStore.getApplicant(relief.applicantId),
    ]);
    if (!need || !applicant) return err(response, 404, 'relief_need_not_found');
    const nowMs = now();
    const view = await reliefNeedView(relief, need, applicant, nowMs);
    return sendJson(response, 200, {
      network,
      need: view,
      sharedEndpoints: sharedEndpointsFor(
        needId,
        view.escrow ? view.escrow.id : null,
        view.escrow ? view.escrow.condition : null
      ),
    });
  }

  async function handleGetNeedEscrow(response, needId) {
    const relief = await verinowStore.getReliefNeed(needId);
    if (!relief) return err(response, 404, 'relief_need_not_found');
    const need = await portalStore.getNeed(needId);
    if (!need) return err(response, 404, 'relief_need_not_found');
    const nowMs = now();
    const summary = await escrowSummaryForNeed(needId, nowMs, need);
    const snap = shippingSnapshotOf(need);
    return sendJson(response, 200, {
      network,
      needId,
      destinationTag: need.destinationTag,
      cancelAfterDays: need.cancelAfterDays,
      shippingTier: snap.shippingTier,
      shippingCutoffSeconds: snap.shippingCutoffSeconds,
      ...summary,
      sharedEndpoints: sharedEndpointsFor(
        needId,
        summary.escrow ? summary.escrow.id : null,
        summary.escrow ? summary.escrow.condition : null
      ),
    });
  }

  async function handleWithdrawNeed(request, response, needId) {
    const caller = await authenticateCallerFirst(request, response);
    if (!caller) return undefined;
    const relief = await verinowStore.getReliefNeed(needId);
    if (!relief) return err(response, 404, 'relief_need_not_found');
    const [need, applicant] = await Promise.all([
      portalStore.getNeed(needId),
      verinowStore.getApplicant(relief.applicantId),
    ]);
    if (!need || !applicant) return err(response, 404, 'relief_need_not_found');
    if (caller.kind === 'applicant' && caller.ctx.session.address !== applicant.xrplAddress) {
      return err(response, 403, 'wrong_wallet', { expected: applicant.xrplAddress });
    }
    const auth = caller.kind === 'reviewer'
      ? { kind: 'reviewer', actor: { account: applicant.xrplAddress, method: 'reviewer' }, principal: caller.principal }
      : { kind: 'applicant', actor: { account: caller.ctx.session.address, method: caller.ctx.session.authMethod || 'wallet' }, ctx: caller.ctx };
    const live = deliveryStore ? (await deliveryStore.listEscrowsForNeeds([needId])).some((e) => e.status === 'funded' || e.status === 'released') : false;
    if (live) return err(response, 409, 'need_already_funded');
    const nowMs = now();
    const withdrawn = await portalStore.withdrawNeed(needId, need.applicationId, auth.actor, nowMs);
    if (!withdrawn || withdrawn.conflict) {
      return err(response, 409, 'need_cannot_withdraw', withdrawn && withdrawn.status ? { status: withdrawn.status } : {});
    }
    return sendJson(response, 200, {
      network,
      need: await reliefNeedView(relief, withdrawn, applicant, nowMs),
    });
  }

  function sendKnownError(response, error) {
    if (error instanceof VeriNowError) {
      err(response, error.status, error.code, error.extra);
      return true;
    }
    if (error instanceof CharityPortalError) {
      err(response, error.status || 400, error.code, error.field ? { field: error.field } : {});
      return true;
    }
    if (error instanceof ShippingTierError) {
      err(response, 400, error.code, error.field ? { field: error.field } : {});
      return true;
    }
    return false;
  }

  async function handleVeriNow(request, response, url) {
    const path = url.pathname;
    let m;
    try {
      // Pre-hooks on shared zero-custody XRPL routes for VeriNow relief needs.
      if (request.method === 'POST') {
        if ((m = ROUTES.sharedGiftStart.exec(path))) {
          return await guardSharedReliefNeed(response, m[1].toLowerCase());
        }
        if ((m = ROUTES.sharedReleaseKeys.exec(path))) {
          return await guardSharedReliefNeed(response, m[1].toLowerCase());
        }
        if ((m = ROUTES.sharedCharityHalf.exec(path))) {
          const kit = donorStore ? await donorStore.getReleaseKit(m[1].toUpperCase()) : null;
          if (kit && kit.needId) return await guardSharedReliefNeed(response, kit.needId);
        }
        if ((m = ROUTES.sharedProofStart.exec(path))) {
          const esc = deliveryStore ? await deliveryStore.getEscrow(m[1].toLowerCase()) : null;
          if (esc && esc.needId) return await guardSharedReliefNeed(response, esc.needId);
        }
        if ((m = ROUTES.sharedDecision.exec(path))) {
          const proof = deliveryStore ? await deliveryStore.getProof(m[1].toLowerCase()) : null;
          if (proof && proof.needId) return await guardSharedReliefNeed(response, proof.needId);
        }
        if ((m = ROUTES.sharedRollover.exec(path))) {
          const req = donorStore && typeof donorStore.getGiftRequest === 'function'
            ? await donorStore.getGiftRequest(m[1].toLowerCase()) : null;
          if (req && req.needId) return await guardSharedReliefNeed(response, req.needId);
        }
      }

      if (!path.startsWith('/v1/verinow')) return false;

      // Strictly fail-closed gate on every /v1/verinow/* route (VERINOW_TESTNET=enabled).
      if (!requireGate(response)) return true;

      if (path === '/v1/verinow/auth/xaman/start') {
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        return await handleXamanStart(request, response), true;
      }
      if ((m = /^\/v1\/verinow\/auth\/xaman\/([^/]+)$/.exec(path))) {
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        return await handleXamanPoll(request, response, m[1]), true;
      }
      if (path === '/v1/verinow/auth/logout') {
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        return await handleLogout(request, response), true;
      }
      if (path === '/v1/verinow/status') {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handleStatus(response), true;
      }
      if (path === '/v1/verinow/applicants') {
        if (request.method === 'POST') return await handleRegisterApplicant(request, response), true;
        if (request.method === 'GET') return await handleListApplicants(request, response, url), true;
        return methodNotAllowed(response, 'GET, POST'), true;
      }
      if ((m = ROUTES.applicantVerifyEmail.exec(path))) {
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        return await handleVerifyEmail(request, response, m[1].toLowerCase()), true;
      }
      if ((m = ROUTES.applicantVerify.exec(path))) {
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        return await handleVerifyApplicant(request, response, m[1].toLowerCase()), true;
      }
      if ((m = ROUTES.applicant.exec(path))) {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handleGetApplicant(request, response, m[1].toLowerCase()), true;
      }
      if (path === '/v1/verinow/needs') {
        if (request.method === 'POST') return await handleCreateNeed(request, response), true;
        if (request.method === 'GET') return await handleListNeeds(response, url), true;
        return methodNotAllowed(response, 'GET, POST'), true;
      }
      if ((m = ROUTES.needEscrow.exec(path))) {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handleGetNeedEscrow(response, m[1].toLowerCase()), true;
      }
      if ((m = ROUTES.needWithdraw.exec(path))) {
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        return await handleWithdrawNeed(request, response, m[1].toLowerCase()), true;
      }
      if ((m = ROUTES.need.exec(path))) {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handleGetNeed(response, m[1].toLowerCase()), true;
      }

      return err(response, 404, 'not_found'), true;
    } catch (error) {
      if (error && error.name === 'JsonDepthError') throw error;
      if (!response.headersSent && sendKnownError(response, error)) return true;
      console.error('VeriNow request failed (' + (error && error.code ? error.code : 'error') + ').');
      if (!response.headersSent) err(response, 503, 'verinow_unavailable');
      return true;
    }
  }

  return handleVeriNow;
}

module.exports = {
  createVeriNowRoutes,
  applicantToValidationInput,
};
