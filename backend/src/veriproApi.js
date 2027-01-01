'use strict';

/**
 * VeriPro Job Connector HTTP API: /v1/veripro/*.
 * Instant payment upon verified completion — 0% platform fees. Just pure payment.
 *
 * Reuses VeriChar's exact zero-custody XRPL PREIMAGE-SHA-256 conditional escrow,
 * off-ledger cryptographic fulfillment vault, delivery proof, shipping tiers,
 * Xaman wallet sign-in, and pre-expiry rollover engine.
 *
 * Core invariant: a verified professional/tradesperson/supplier taps Accept first;
 * only then does EscrowCreate lock funds directly to that professional's XRPL wallet.
 *
 * Strictly fail-closed behind evaluateVeriProGate (VERIPRO_TESTNET=enabled on Testnet;
 * closed on Mainnet and every other network; left unset in render.yaml).
 */

const { randomBytes, randomUUID, createHash, timingSafeEqual } = require('node:crypto');
const xrpl = require('xrpl');
const {
  toClassicAddress, validateNeedInput, presentNeed, CharityPortalError, readSessionToken, hashSessionToken,
  createSessionToken, sameHex, SESSION_TTL_SECONDS, PORTAL_PROOF_DOMAINS,
} = require('./charityPortal');
const xaman = require('./xamanSignIn');
const { xamanReturnUrl } = require('./mobileReturn');
const { setXamanResumeCookie, verifyXamanResumeCookie, clearXamanResumeCookie } = require('./xamanResumeCookie');
const { portalCookieCsrfAllowed } = require('./charityPortal');
const { presentBio, protectedApplication } = require('./charityBio');
const { needArea } = require('./charityArea');
const { encryptPrivateData, decryptPrivateData } = require('./applicationData');
const { DPOP_HEADER, DPOP_NONCE_TTL_MS, DEFAULT_PUBLIC_API_ORIGIN, verifyDeviceProof } = require('./deviceProof');
const { createSlidingWindow } = require('./securityHeaders');
const { publicHttpsUrl } = require('./publicHttpsUrl');
const {
  ShippingTierError,
  shippingSnapshotOf,
  snapshotForTier,
  shippingTierCatalog,
} = require('./shippingTiers');
const rolloverPrompt = require('./rolloverPrompt');
const { CURRENT_AGREEMENT, isCurrentAcceptance, sha256: confidentialityHash } = require('./proConfidentiality');
const { NEED_TRADE_CATEGORIES } = require('./charityPortal');
const records = require('./branchRecords');
const earningsQuery = require('./earningsExport');

const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const UUID_RE = new RegExp('^' + UUID + '$', 'i');
const HEX64 = /^[0-9a-f]{64}$/;
const EMAIL_RE = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]{2,}$/;
const EMAIL_CHALLENGE_TTL_MS = 24 * 60 * 60 * 1000;
const VERIPRO_XAMAN_SCOPE = 'veripro_member';
const VERIPRO_WALLET_REG_SCOPE = 'veripro_wallet_registration';
const WALLET_REG_PROOF_TTL_MS = 30 * 60 * 1000;
const WALLET_PROOF_PREFIX = 'vpwp_';

const MEMBER_ROLES = Object.freeze(['professional', 'tradesperson', 'supplier', 'client']);
const PRO_ACCEPT_ROLES = Object.freeze(['professional', 'tradesperson', 'supplier']);
const SOURCE_WINGS = Object.freeze(['veripro', 'verichar', 'verinow', 'vericare']);
const TRADE_CATEGORIES = NEED_TRADE_CATEGORIES;
const PUBLIC_RECORD_SOURCES = Object.freeze([
  'state_contractor_license',
  'state_business_registry',
  'sam_gov',
  'secretary_of_state',
  'irs_eo_bmf',
  'nppes_registry',
]);
const CREW_DEFAULT_TRADES = Object.freeze([
  'electrical',
  'plumbing',
  'hvac',
  'roofing_structural',
  'general_contracting',
  'civil_infrastructure',
]);

const ROUTES = {
  member: new RegExp('^/v1/veripro/members/(' + UUID + ')$', 'i'),
  memberVerify: new RegExp('^/v1/veripro/members/(' + UUID + ')/verify$', 'i'),
  memberVerifyEmail: new RegExp('^/v1/veripro/members/(' + UUID + ')/verify-email$', 'i'),
  job: new RegExp('^/v1/veripro/jobs/(' + UUID + ')$', 'i'),
  jobAccept: new RegExp('^/v1/veripro/jobs/(' + UUID + ')/accept$', 'i'),
  jobReleaseClaim: new RegExp('^/v1/veripro/jobs/(' + UUID + ')/release-claim$', 'i'),
  jobWithdraw: new RegExp('^/v1/veripro/jobs/(' + UUID + ')/withdraw$', 'i'),
  jobEscrow: new RegExp('^/v1/veripro/jobs/(' + UUID + ')/escrow$', 'i'),
  // Pre-hooks on shared zero-custody XRPL escrow, release-key, delivery, and rollover routes.
  sharedGiftStart: new RegExp('^/v1/donor/needs/(' + UUID + ')/gifts$', 'i'),
  sharedReleaseKeys: new RegExp('^/v1/custody/needs/(' + UUID + ')/release-keys$', 'i'),
  sharedCharityHalf: new RegExp('^/v1/custody/release-kits/([0-9A-Fa-f]{10,256})/charity-half$', 'i'),
  sharedProofStart: new RegExp('^/v1/deliveries/escrows/(' + UUID + ')/proofs$', 'i'),
  sharedDecision: new RegExp('^/v1/charity/deliveries/(' + UUID + ')/decision$', 'i'),
  sharedRollover: new RegExp('^/v1/donor/gift-requests/(' + UUID + ')/rollover$', 'i'),
};

const REGISTER_REQUIRED = [
  'memberRole', 'organizationName', 'tradeCategory', 'jurisdiction',
  'publicRecord', 'contactEmail',
];
const REGISTER_OPTIONAL = ['xrplAddress', 'walletProofToken', 'applicationId', 'challengeToken'];
const VERIFY_REQUIRED = ['decision'];
const VERIFY_OPTIONAL = ['publicRecord', 'contactEmail', 'sanctionsScreening', 'reason'];
const JOB_REQUIRED = [
  'posterMemberId', 'tradeCategory', 'jobTitle', 'jurisdiction', 'scopeSummary',
  'amountUsd', 'unitPriceXrp', 'quantity', 'listingExpiresAt', 'cancelAfterDays',
];
const JOB_OPTIONAL = [
  'sourceWing', 'currency', 'shippingTier', 'vendorDestinationTag', 'postalCode',
];

class VeriProError extends Error {
  constructor(code, status = 400, extra = {}) {
    super(code);
    this.name = 'VeriProError';
    this.code = code;
    this.status = status;
    this.extra = extra;
  }
}

/**
 * Strictly fail-closed gate for VeriPro (XRPL Testnet only).
 * Unset or any value other than VERIPRO_TESTNET=enabled stays closed.
 * Mainnet and every non-testnet network always stay closed.
 */
function evaluateVeriProGate({ network = 'testnet', env = process.env } = {}) {
  if (network !== 'testnet') {
    return { allowed: false, reason: 'mainnet_disabled' };
  }
  const flag = env && typeof env.VERIPRO_TESTNET === 'string' ? env.VERIPRO_TESTNET.trim().toLowerCase() : '';
  if (flag !== 'enabled') {
    return { allowed: false, reason: 'veripro_disabled' };
  }
  return { allowed: true, reason: 'open' };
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
  if (typeof value !== 'string') throw new VeriProError('invalid_field', 400, { field });
  const text = value.trim();
  if (text.length < 1 || text.length > max || /[<>\u0000-\u001f]/.test(text)) {
    throw new VeriProError('invalid_field', 400, { field });
  }
  return text;
}

function exactFields(body, required, optional = []) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new VeriProError('invalid_body', 400);
  }
  for (const k of Object.keys(body)) {
    if (!required.includes(k) && !optional.includes(k)) {
      throw new VeriProError('unknown_field', 400, { field: k });
    }
  }
  for (const k of required) {
    if (body[k] === undefined || body[k] === null || body[k] === '') {
      throw new VeriProError('missing_field', 400, { field: k });
    }
  }
}

function parseAmountUsd(value) {
  const n = typeof value === 'string' ? Number(value.trim()) : value;
  if (typeof n !== 'number' || !Number.isFinite(n) || n <= 0 || n > 10_000_000) {
    throw new VeriProError('invalid_field', 400, { field: 'amountUsd' });
  }
  return Math.round(n * 100) / 100;
}

function parseSourceUrl(url) {
  if (url === undefined || url === null || url === '') return null;
  if (typeof url !== 'string' || url.length > 500) {
    throw new VeriProError('invalid_field', 400, { field: 'publicRecord.sourceUrl' });
  }
  const parsed = publicHttpsUrl(url);
  if (!parsed) {
    throw new VeriProError('invalid_field', 400, { field: 'publicRecord.sourceUrl' });
  }
  return parsed;
}

function presentMember(m) {
  return {
    id: m.id,
    memberRole: m.memberRole,
    organizationName: m.organizationName,
    tradeCategory: m.tradeCategory,
    jurisdiction: m.jurisdiction,
    xrplAddress: m.xrplAddress,
    applicationId: m.applicationId,
    status: m.status,
    publicRecord: {
      source: m.publicRecord.source,
      matchResult: m.publicRecord.matchResult,
      recordId: m.publicRecord.recordId,
      ...(m.publicRecord.sourceUrl ? { sourceUrl: m.publicRecord.sourceUrl } : {}),
    },
    contactEmail: {
      address: m.contactEmail.address,
      verified: Boolean(m.contactEmail.verified),
      verifiedAt: m.contactEmail.verifiedAt,
    },
    sanctionsScreening: {
      result: m.sanctionsScreening.result,
      screenedAt: m.sanctionsScreening.screenedAt,
    },
    verifiedAt: m.verifiedAt,
    rejectionReason: m.rejectionReason,
    createdAt: m.createdAt,
    updatedAt: m.updatedAt,
  };
}

function presentProSummary(m) {
  if (!m) return null;
  return {
    id: m.id,
    memberRole: m.memberRole,
    organizationName: m.organizationName,
    tradeCategory: m.tradeCategory,
    jurisdiction: m.jurisdiction,
    xrplAddress: m.xrplAddress,
    status: m.status,
  };
}

function createVeriProRoutes({
  sendJson,
  readBody,
  veriproStore,
  portalStore,
  deliveryStore,
  donorStore,
  vendorStore,
  resolveCharity = null,
  authenticateReviewer,
  screeningGate,
  emailSender = null,
  verifyChallenge = null,
  xamanClient = null,
  walletProofNonces = null,
  deviceProofStore = null,
  publicApiOrigin = null,
  controlledAddresses = new Set(),
  network = 'testnet',
  env = process.env,
  production = process.env.NODE_ENV === 'production' || Boolean(process.env.RENDER),
  corsOrigins = null,
  now = () => Date.now(),
  confidentialityAgreement = CURRENT_AGREEMENT,
} = {}) {
  const agreement = Object.freeze({
    ...confidentialityAgreement,
    textSha256: confidentialityHash(confidentialityAgreement.text),
  });
  const err = (res, status, code, extra = {}) => sendJson(res, status, { error: code, ...extra });
  const methodNotAllowed = (res, allow) => {
    res.setHeader('Allow', allow);
    return err(res, 405, 'method_not_allowed');
  };

  function requireGate(response) {
    const gate = evaluateVeriProGate({ network, env });
    if (gate.allowed) return true;
    err(response, 503, gate.reason, { network });
    return false;
  }

  async function guardSharedProJob(response, needId, { requireAccepted = false } = {}) {
    if (!veriproStore || !needId || !UUID_RE.test(needId)) return false;
    const job = await veriproStore.getJob(needId);
    if (!job) return false;
    if (!requireGate(response)) return true;
    if (requireAccepted && !job.acceptedProId) {
      err(response, 409, 'job_not_accepted', {
        needId,
        reason: 'A verified professional must accept this job before EscrowCreate locks funds to their XRPL wallet.',
      });
      return true;
    }
    // EscrowCreate must lock funds to the accepted pro's wallet, not the poster's.
    // If acceptance was recorded but the shared need was not bound to that wallet, fail closed.
    if (requireAccepted && job.acceptedProId) {
      const [need, pro] = await Promise.all([
        portalStore.getNeed(needId),
        veriproStore.getMember(job.acceptedProId),
      ]);
      if (!need || !pro || need.vendorAddress !== pro.xrplAddress) {
        err(response, 409, 'vendor_wallet_mismatch', {
          needId,
          reason: 'EscrowCreate stays blocked until the shared need is bound to the XRPL wallet of the accepted professional.',
        });
        return true;
      }
    }
    return false;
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
      const tooLarge = (error && (error.status === 413 || error.code === 'PAYLOAD_TOO_LARGE'));
      err(response, tooLarge ? 413 : 400, tooLarge ? 'payload_too_large' : 'invalid_json');
      return null;
    }
  }

  function requireReviewer(request, response) {
    const principal = typeof authenticateReviewer === 'function' ? authenticateReviewer(request) : null;
    if (!principal) {
      err(response, 401, 'unauthorized');
      return null;
    }
    if (!Array.isArray(principal.scopes) || !principal.scopes.includes('applications:review')) {
      err(response, 403, 'forbidden');
      return null;
    }
    return principal;
  }

  function extractMemberToken(request) {
    return readSessionToken(request, { production, corsOrigins });
  }

  async function resolveMemberWalletSession(request, response) {
    const token = extractMemberToken(request);
    if (!token) {
      err(response, 401, 'unauthorized');
      return null;
    }
    let session;
    try {
      session = portalStore && typeof portalStore.getSession === 'function'
        ? await portalStore.getSession(hashSessionToken(token), now()) : null;
    } catch {
      err(response, 503, 'veripro_unavailable');
      return null;
    }
    if (!session) {
      err(response, 401, 'session_expired');
      return null;
    }
    if (session.authMethod && session.authMethod !== 'wallet') {
      err(response, 403, 'wallet_signature_required');
      return null;
    }
    const member = typeof veriproStore.getMemberByAddress === 'function'
      ? await veriproStore.getMemberByAddress(session.address) : null;
    if (!member || member.status !== 'verified') {
      err(response, 403, 'member_not_verified');
      return null;
    }
    return { session, member };
  }

  const EMAIL_SEND_WINDOW_MS = 15 * 60 * 1000;
  const EMAIL_MAX_SENDS_PER_WINDOW = 3;
  const emailSends = createSlidingWindow({ windowMs: EMAIL_SEND_WINDOW_MS, now, maxKeys: 10_000 });
  function allowEmailSend(emailHash) {
    return emailSends.hit(emailHash, EMAIL_MAX_SENDS_PER_WINDOW).allowed;
  }

  /** B-6: authenticate caller (reviewer or member wallet) before checking resource existence. */
  async function authenticateCallerFirst(request, response) {
    const principal = typeof authenticateReviewer === 'function' ? authenticateReviewer(request) : null;
    if (principal && Array.isArray(principal.scopes) && principal.scopes.includes('applications:review')) {
      return { kind: 'reviewer', principal };
    }
    if (extractMemberToken(request)) {
      const ctx = await resolveMemberWalletSession(request, response);
      if (!ctx) return null;
      return { kind: 'member', ctx, member: ctx.member };
    }
    err(response, 401, 'unauthorized');
    return null;
  }

  async function requireReviewerOrMemberWallet(request, response, expectedMember) {
    const principal = typeof authenticateReviewer === 'function' ? authenticateReviewer(request) : null;
    if (principal && Array.isArray(principal.scopes) && principal.scopes.includes('applications:review')) {
      return { kind: 'reviewer', actor: { account: expectedMember.xrplAddress, method: 'reviewer' }, principal, member: expectedMember };
    }
    if (extractMemberToken(request)) {
      const ctx = await resolveMemberWalletSession(request, response);
      if (!ctx) return null;
      if (ctx.member.id !== expectedMember.id || ctx.session.address !== expectedMember.xrplAddress) {
        err(response, 403, 'wrong_wallet');
        return null;
      }
      return { kind: 'member', actor: { account: ctx.session.address, method: ctx.session.authMethod || 'wallet' }, ctx, member: ctx.member };
    }
    err(response, 401, 'unauthorized');
    return null;
  }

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

  function defaultTierForTrade(tradeCategory) {
    return CREW_DEFAULT_TRADES.includes(tradeCategory) ? 'crew_dispatch' : 'domestic_express';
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

  async function preloadJobData(needIds) {
    const ids = [...new Set(needIds)];
    const [keys, escrows] = await Promise.all([
      donorStore && ids.length ? donorStore.listReleaseKeys(ids) : new Map(),
      deliveryStore && ids.length
        ? (typeof deliveryStore.listAllEscrowsForNeeds === 'function' ? deliveryStore.listAllEscrowsForNeeds(ids) : deliveryStore.listEscrowsForNeeds(ids))
        : [],
    ]);
    const byNeed = new Map();
    for (const e of escrows) {
      if (!byNeed.has(e.needId)) byNeed.set(e.needId, []);
      byNeed.get(e.needId).push(e);
    }
    const live = [];
    for (const list of byNeed.values()) live.push(list.find((e) => e.status === 'funded' || e.status === 'released') || list[0]);
    const escrowIds = live.map((e) => e.id);
    const load = async (store, bulk, single, args, keyOf) => {
      if (!store || !args.length) return [];
      if (typeof store[bulk] === 'function') return store[bulk](args);
      if (!single || typeof store[single] !== 'function') return [];
      return (await Promise.all(args.map((id) => store[single](id)))).filter(Boolean);
    };
    const [proofs, shipments] = await Promise.all([
      load(deliveryStore, 'listProofsForEscrows', null, escrowIds),
      vendorStore && typeof vendorStore.getShipment === 'function'
        ? load(vendorStore, 'listShipmentsForEscrows', 'getShipment', escrowIds) : [],
    ]);
    return { keys, byNeed, proofs, shipments };
  }

  async function escrowSummaryForJob(needId, nowMs, need = null, preloaded = null) {
    const keys = preloaded
      ? (preloaded.keys.get(needId) || { vendor: null, charity: null })
      : donorStore ? await donorStore.getReleaseKeys(needId) : { vendor: null, charity: null };
    const escrows = preloaded ? (preloaded.byNeed.get(needId) || [])
      : deliveryStore ? await deliveryStore.listEscrowsForNeeds([needId]) : [];
    const liveEscrow = escrows.find((e) => e.status === 'funded' || e.status === 'released') || escrows[0] || null;
    let latestProof = null;
    let shipment = null;
    let rollover = null;
    let shipping = null;
    if (liveEscrow) {
      const proofs = preloaded ? preloaded.proofs.filter((p) => p.escrowId === liveEscrow.id)
        : typeof deliveryStore.listProofsForEscrows === 'function'
          ? await deliveryStore.listProofsForEscrows([liveEscrow.id]) : [];
      latestProof = proofs[proofs.length - 1] || null;
      shipment = preloaded ? (preloaded.shipments.find((s) => s.escrowId === liveEscrow.id) || null)
        : vendorStore && typeof vendorStore.getShipment === 'function'
          ? await vendorStore.getShipment(liveEscrow.id) : null;
      const submitted = await rolloverSubmittedFor(needId);
      const snap = liveEscrow.shippingTier && Number.isInteger(liveEscrow.shippingCutoffSeconds)
        ? shippingSnapshotOf(liveEscrow)
        : shippingSnapshotOf(need);
      shipping = {
        shippingTier: snap.shippingTier,
        shippingCutoffSeconds: snap.shippingCutoffSeconds,
        carrierTrackingRequired: snap.carrierTrackingRequired,
        sameDayDeliveryOnly: snap.sameDayDeliveryOnly,
        gracePeriodSeconds: snap.gracePeriodSeconds,
      };
      rollover = rolloverPrompt.evaluateRolloverPrompt({
        escrow: { ...liveEscrow, shippingTier: snap.shippingTier, shippingCutoffSeconds: snap.shippingCutoffSeconds },
        shipment,
        charityConfirmed: Boolean(latestProof && latestProof.status === 'confirmed'),
        nowMs,
        rolloverSubmitted: submitted.has(liveEscrow.id),
      });
    } else if (need) {
      const snap = shippingSnapshotOf(need);
      shipping = {
        shippingTier: snap.shippingTier,
        shippingCutoffSeconds: snap.shippingCutoffSeconds,
        carrierTrackingRequired: snap.carrierTrackingRequired,
        sameDayDeliveryOnly: snap.sameDayDeliveryOnly,
        gracePeriodSeconds: snap.gracePeriodSeconds,
      };
    }
    return {
      releaseKeysReady: Boolean(keys && keys.vendor && keys.charity),
      releaseKeys: {
        vendor: Boolean(keys && keys.vendor),
        charity: Boolean(keys && keys.charity),
      },
      escrow: liveEscrow ? {
        id: liveEscrow.id,
        status: liveEscrow.status,
        condition: liveEscrow.condition,
        destinationTag: liveEscrow.destinationTag ?? null,
        cancelAfterIso: liveEscrow.cancelAfterIso || null,
        amountDrops: liveEscrow.amountDrops || null,
        escrowSequence: liveEscrow.escrowSequence ?? null,
        fundedAt: liveEscrow.fundedAt || null,
        releasedAt: liveEscrow.releasedAt || null,
      } : null,
      latestProof: latestProof ? {
        id: latestProof.id,
        status: latestProof.status,
        deliveredAt: latestProof.deliveredAt || null,
        decidedAt: latestProof.decidedAt || null,
      } : null,
      shipment: shipment ? {
        carrier: shipment.carrier,
        status: shipment.status,
        carrierDeliveredAt: shipment.carrierDeliveredAt || null,
      } : null,
      shipping,
      rollover,
    };
  }

  function sharedRoutesFor(needId, escrowId = null, condition = null) {
    return {
      acceptJob: '/v1/veripro/jobs/' + needId + '/accept',
      releaseKeys: '/v1/custody/needs/' + needId + '/release-keys',
      fundEscrow: '/v1/donor/needs/' + needId + '/gifts',
      submitProof: escrowId ? '/v1/deliveries/escrows/' + escrowId + '/proofs' : '/v1/deliveries/escrows/:escrowId/proofs',
      confirmDelivery: '/v1/charity/deliveries/:proofId/decision',
      charityHalf: condition ? '/v1/custody/release-kits/' + condition + '/charity-half' : '/v1/custody/release-kits/:condition/charity-half',
    };
  }


  function canViewDetails(member) {
    return Boolean(member && member.status === 'verified'
      && (!member.publicRecord || member.publicRecord.matchResult !== 'revoked'));
  }

  async function confidentialityFor(memberId) {
    if (!memberId || !veriproStore || typeof veriproStore.getConfidentialityAcceptance !== 'function') return false;
    const [member, record] = await Promise.all([
      veriproStore.getMember(memberId),
      veriproStore.getConfidentialityAcceptance(memberId, agreement.version, agreement.textSha256),
    ]);
    return Boolean(canViewDetails(member)
      && isCurrentAcceptance(record, memberId, agreement)
      && record.account === member.xrplAddress);
  }

  async function confidentialityForRead(memberId, cache = null) {
    if (!memberId) return false;
    if (cache && cache.has(memberId)) return cache.get(memberId);
    const pending = confidentialityFor(memberId).catch(() => false);
    if (cache) cache.set(memberId, pending);
    return pending;
  }

  const sameMember = (a, b) => Boolean(a && b && String(a) === String(b));
  const needTrade = (need) => (need && need.tradeCategory) || 'general_contracting';

  function matchesProfile(member, category) {
    return Boolean(member && member.status === 'verified'
      && (!member.publicRecord || member.publicRecord.matchResult !== 'revoked')
      && PRO_ACCEPT_ROLES.includes(member.memberRole)
      && TRADE_CATEGORIES.includes(category)
      && member.tradeCategory === category);
  }

  function matchesPayout(member, amountUsd) {
    if (!member || amountUsd == null) return true;
    // Dollar amounts are never derived from XRP; a need without one remains visible.
    const amount = Number(amountUsd);
    if (member.payoutMinUsd != null && amount < member.payoutMinUsd) return false;
    if (member.payoutMaxUsd != null && amount > member.payoutMaxUsd) return false;
    return true;
  }

  function charityClaimedBy(need, viewer) {
    if (!need || !viewer) return false;
    if (need.claimedByMemberId) return sameMember(need.claimedByMemberId, viewer.id);
    return Boolean(need.vendorAddress && viewer.xrplAddress && need.vendorAddress === viewer.xrplAddress);
  }

  function nativeDetailsVisible(job, viewer) {
    return Boolean(job && viewer && canViewDetails(viewer)
      && (sameMember(job.acceptedProId, viewer.id) || sameMember(job.posterMemberId, viewer.id)));
  }

  function charityPostalCode(need, charityInfo) {
    const bio = charityInfo && charityInfo.bio;
    return need.postalCode || (bio && !bio.areaOnly && bio.postalCode) || null;
  }

  function previewJob(view, need) {
    const item = need ? need.item : view.jobTitle;
    const preview = {
      needId: view.needId,
      item,
      quantity: view.quantity,
      jobTitle: need ? String(view.quantity) + ' × ' + String(item) : view.jobTitle,
      tradeCategory: view.tradeCategory,
      amountUsd: view.amountUsd,
      amountUsdCents: view.amountUsdCents,
      totalXrp: view.totalXrp,
      totalDrops: view.totalDrops,
      currency: view.currency,
      status: view.status,
      preview: true,
    };
    if (view.postalCode) preview.postalCode = view.postalCode;
    if (view.area) preview.area = view.area;
    return preview;
  }

  function reviewerPreview(job, need) {
    const preview = previewJob(job, need);
    // The reviewer's response is not the claiming professional's view.
    delete preview.postalCode;
    return preview;
  }

  async function viewingMember(request) {
    const id = await viewingMemberId(request);
    if (!id) return null;
    const member = await veriproStore.getMember(id);
    return canViewDetails(member) ? member : null;
  }

  async function charityNeedJobView(need, charityInfo, acceptedPro, nowMs, viewerMemberId = null, preloaded = null) {
    const base = presentNeed(need, { nowMs });
    const summary = await escrowSummaryForJob(need.id, nowMs, need, preloaded);
    const isClaimed = Boolean(need.vendorAddress);
    let derivedStatus = isClaimed ? 'accepted' : 'open';
    if (need.status === 'withdrawn') derivedStatus = 'cancelled';
    else if (summary.escrow) {
      if (summary.escrow.status === 'released') derivedStatus = 'completed';
      else if (summary.escrow.status === 'funded' && derivedStatus !== 'completed') derivedStatus = 'funded';
    }
    const charityName = charityInfo && charityInfo.name ? charityInfo.name : 'Verified charity';
    const bio = charityInfo && charityInfo.bio ? charityInfo.bio : null;
    const areaOnly = Boolean(bio && bio.areaOnly);
    let jurisdiction = 'Verified charity need';
    if (bio) {
      const parts = [bio.city, bio.region, areaOnly ? null : bio.postalCode].filter(Boolean);
      if (parts.length) jurisdiction = parts.join(', ');
    }
    let claimant = Boolean(viewerMemberId && need.claimedByMemberId && String(viewerMemberId) === String(need.claimedByMemberId));
    if (!claimant && viewerMemberId && !need.claimedByMemberId && need.vendorAddress) {
      claimant = charityClaimedBy(need, await veriproStore.getMember(viewerMemberId));
    }
    if (claimant) {
      try {
        claimant = canViewDetails(await veriproStore.getMember(viewerMemberId));
      } catch {
        claimant = false;
      }
    }
    const agreed = areaOnly && claimant ? await confidentialityForRead(viewerMemberId) : false;
    const masked = areaOnly && !(claimant && agreed);
    const amountUsd = base.amountUsd ? Number(base.amountUsd) : null;
    const view = {
      needId: need.id,
      posterMemberId: null,
      posterOrganization: masked ? 'Protected charity (details after accept)' : charityName,
      acceptedProId: need.claimedByMemberId || (claimant ? viewerMemberId : null),
      acceptedPro: acceptedPro ? presentProSummary(acceptedPro) : (isClaimed ? {
        id: need.claimedByMemberId || null,
        organizationName: need.vendorName,
        xrplAddress: need.vendorAddress,
        status: 'verified',
      } : null),
      sourceWing: 'verichar',
      tradeCategory: needTrade(need),
      jobTitle: String(need.quantity) + ' × ' + String(need.item),
      jurisdiction,
      item: need.item,
      scopeSummary: need.description,
      amountUsd,
      amountUsdCents: base.amountUsdCents,
      unitPriceXrp: base.unitPriceXrp,
      totalXrp: base.totalXrp,
      totalDrops: base.totalDrops,
      quantity: base.quantity,
      currency: base.currency,
      vendorName: need.vendorName || null,
      vendorAddress: need.vendorAddress || null,
      vendorDestinationTag: base.vendor ? base.vendor.destinationTag : null,
      destinationTag: base.destinationTag,
      cancelAfterDays: base.cancelAfterDays,
      listingExpiresAt: base.listingExpiresAt,
      shippingTier: summary.shipping ? summary.shipping.shippingTier : base.shippingTier,
      status: derivedStatus,
      needStatus: base.status,
      claimed: isClaimed,
      sensitiveMasked: masked,
      escrowEligible: isClaimed,
      escrow: summary.escrow,
      latestProof: summary.latestProof,
      shipment: summary.shipment,
      releaseKeys: summary.releaseKeys,
      releaseKeysReady: summary.releaseKeysReady,
      rollover: summary.rollover,
      acceptedAt: need.claimedAt || null,
      completedAt: summary.escrow && summary.escrow.status === 'released' ? (summary.escrow.releasedAt || null) : null,
      createdAt: base.createdAt,
      updatedAt: base.updatedAt,
      ...(masked ? {} : { postalCode: charityPostalCode(need, charityInfo) }),
      ...(masked && needArea(need, bio) ? { area: needArea(need, bio) } : {}),
      platformFeePercent: 0,
      sharedRoutes: sharedRoutesFor(
        need.id,
        summary.escrow ? summary.escrow.id : null,
        summary.escrow ? summary.escrow.condition : null,
      ),
    };
    if (!claimant) return previewJob(view, need);
    if (masked) {
      return {
        ...previewJob(view, need),
        posterMemberId: null,
        acceptedProId: need.claimedByMemberId || (claimant ? viewerMemberId : null),
        posterOrganization: 'Protected charity (details after accept)',
        sensitiveMasked: true,
        confidentialityRequired: true,
      };
    }
    return view;
  }

  async function jobView(job, need, poster, acceptedPro, nowMs, preloaded = null) {
    const base = need ? presentNeed(need, nowMs) : null;
    const summary = await escrowSummaryForJob(job.needId, nowMs, need, preloaded);
    // Reflect live escrow/proof progression on the derived job stage.
    let derivedStatus = job.jobStatus;
    if (summary.escrow) {
      if (summary.escrow.status === 'released') derivedStatus = 'completed';
      else if (summary.escrow.status === 'funded' && derivedStatus !== 'completed') derivedStatus = 'funded';
    }
    return {
      needId: job.needId,
      posterMemberId: job.posterMemberId,
      posterOrganization: poster ? poster.organizationName : null,
      acceptedProId: job.acceptedProId,
      acceptedPro: presentProSummary(acceptedPro),
      sourceWing: job.sourceWing,
      tradeCategory: job.tradeCategory,
      jobTitle: job.jobTitle,
      jurisdiction: job.jurisdiction,
      ...(need ? { item: need.item } : {}),
      ...(need && need.postalCode ? { postalCode: need.postalCode } : {}),
      scopeSummary: job.scopeSummary,
      amountUsd: job.amountUsd,
      amountUsdCents: base ? base.amountUsdCents : Math.round(job.amountUsd * 100),
      unitPriceXrp: base ? base.unitPriceXrp : null,
      totalXrp: base ? base.totalXrp : null,
      totalDrops: base ? base.totalDrops : null,
      quantity: base ? base.quantity : 1,
      currency: base ? base.currency : 'XRP',
      vendorName: (base && base.vendor ? base.vendor.name : (need ? need.vendorName : null)) || (acceptedPro ? acceptedPro.organizationName : null),
      vendorAddress: (base && base.vendor ? base.vendor.address : (need ? need.vendorAddress : null)) || (acceptedPro ? acceptedPro.xrplAddress : null),
      vendorDestinationTag: (base && base.vendor ? base.vendor.destinationTag : (need ? need.vendorDestinationTag : null)) ?? null,
      destinationTag: base ? base.destinationTag : null,
      cancelAfterDays: base ? base.cancelAfterDays : null,
      listingExpiresAt: base ? base.listingExpiresAt : null,
      shippingTier: summary.shipping ? summary.shipping.shippingTier : (base ? base.shippingTier : null),
      status: derivedStatus,
      needStatus: base ? base.status : null,
      escrowEligible: Boolean(job.acceptedProId),
      escrow: summary.escrow,
      latestProof: summary.latestProof,
      shipment: summary.shipment,
      releaseKeys: summary.releaseKeys,
      releaseKeysReady: summary.releaseKeysReady,
      rollover: summary.rollover,
      acceptedAt: job.acceptedAt,
      completedAt: job.completedAt,
      createdAt: job.createdAt,
      updatedAt: job.updatedAt,
      platformFeePercent: 0,
      sharedRoutes: sharedRoutesFor(
        job.needId,
        summary.escrow ? summary.escrow.id : null,
        summary.escrow ? summary.escrow.condition : null,
      ),
    };
  }

  // --- Xaman wallet sign-in (scoped strictly to verified VeriPro members) ---
  const XAMAN_STARTS_PER_MINUTE = 15;
  const xamanStarts = createSlidingWindow({ windowMs: 60_000, now });
  const xamanReady = () => Boolean(
    xamanClient && typeof xamanClient.createSignIn === 'function'
    && typeof xamanClient.getPayload === 'function'
    && walletProofNonces && portalStore && typeof portalStore.createXamanRequest === 'function'
  );

  const deviceProofOrigin = publicApiOrigin || process.env.PUBLIC_API_ORIGIN || DEFAULT_PUBLIC_API_ORIGIN;

  /**
   * DPoP-style device proof (same verifier and replay store as the Companion account sessions).
   * Returns { present, jkt } or null after answering with an error.
   */
  async function readDeviceProof(request, response, { required = false, expectedJkt = null } = {}) {
    const raw = request && request.headers ? request.headers[DPOP_HEADER] : undefined;
    if (!raw || typeof raw !== 'string') {
      if (required) { err(response, 401, 'device_proof_required'); return null; }
      return { present: false, jkt: null };
    }
    const nowMs = now();
    const v = verifyDeviceProof(raw, { method: request.method, url: request.url, publicApiOrigin: deviceProofOrigin, nowMs, expectedJkt });
    if (!v.ok) { err(response, 401, 'device_proof_invalid', { reason: v.reason }); return null; }
    if (!deviceProofStore || typeof deviceProofStore.consumeDeviceProofNonce !== 'function') {
      err(response, 503, 'device_proof_unavailable');
      return null;
    }
    let fresh;
    try {
      fresh = await deviceProofStore.consumeDeviceProofNonce(v.jkt, v.jti, nowMs + DPOP_NONCE_TTL_MS, nowMs);
    } catch {
      err(response, 503, 'device_proof_unavailable');
      return null;
    }
    if (!fresh) { err(response, 401, 'device_proof_replayed'); return null; }
    return { present: true, jkt: v.jkt };
  }

  async function handleXamanStart(request, response) {
    const device = await readDeviceProof(request, response);
    if (!device) return undefined;
    if (!xamanReady()) return err(response, 503, 'xaman_unavailable');
    if (!xamanStarts.hit('xaman', XAMAN_STARTS_PER_MINUTE).allowed) {
      response.setHeader('retry-after', '60');
      return err(response, 429, 'xaman_busy');
    }
    let body = {};
    // Older callers may start without a body; they receive the web return link.
    if (Number(request.headers['content-length'] || 0) > 0 || request.headers['transfer-encoding']) {
      body = await readJson(request, response);
      if (!body) return undefined;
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
      created = await xamanClient.createSignIn({
        message,
        returnUrl: xamanReturnUrl(body, 'portal', requestId, 'https://verichar.net/veripro?xaman=' + requestId),
      });
      const scope = encryptPrivateData({ scope: VERIPRO_XAMAN_SCOPE, ...(device.jkt ? { jkt: device.jkt } : {}) });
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
      console.error('VeriPro Xaman sign-in could not start (' + (error && error.code ? error.code : 'error') + ').');
      return err(response, 503, 'xaman_unavailable');
    }
    if (body.client === 'web') {
      setXamanResumeCookie(request, response, 'veriproSignIn', requestId, sha256Hex(requestSecret), expiresAt,
        { secure: production, nowMs });
    }
    return sendJson(response, 201, {
      network,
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
    const requestSecret = typeof body.requestSecret === 'string' ? body.requestSecret.trim() : '';
    const resumeByCookie = body.requestSecret === undefined && body.resume === true;
    if (!UUID_RE.test(requestId) || !(HEX64.test(requestSecret) || resumeByCookie)) return err(response, 400, 'invalid_request');
    const record = await portalStore.getXamanRequest(requestId.toLowerCase());
    const allowed = Boolean(record) && (resumeByCookie
      ? portalCookieCsrfAllowed(request, corsOrigins)
        && verifyXamanResumeCookie(request, 'veriproSignIn', requestId, record.secretHash, { secure: production })
      : sameHex(record.secretHash, sha256Hex(requestSecret)));
    if (!allowed) {
      return err(response, 404, 'xaman_request_not_found');
    }
    let boundJkt = null;
    try {
      const scope = decryptPrivateData({
        private_data: record.ein.data, private_nonce: record.ein.nonce, private_auth_tag: record.ein.authTag,
      });
      if (!scope || scope.scope !== VERIPRO_XAMAN_SCOPE) return err(response, 404, 'xaman_request_not_found');
      boundJkt = typeof scope.jkt === 'string' && scope.jkt ? scope.jkt : null;
    } catch {
      return err(response, 404, 'xaman_request_not_found');
    }
    if (boundJkt) {
      // Only the phone whose device key started this sign-in may finish it.
      const device = await readDeviceProof(request, response, { required: true, expectedJkt: boundJkt });
      if (!device) return undefined;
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
    if (!sameHex(xaman.signInMessageHash(message), record.messageHash)) return err(response, 503, 'veripro_unavailable');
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

    const member = typeof veriproStore.getMemberByAddress === 'function'
      ? await veriproStore.getMemberByAddress(result.address) : null;
    if (!member) {
      if (!(await portalStore.finishXamanRequest(record.id, 'not_linked', nowMs))) {
        return err(response, 409, 'xaman_request_used');
      }
      let consumed;
      try {
        consumed = await walletProofNonces.consume({ nonce: record.nonce, challengeHash: record.messageHash, nowMs });
      } catch {
        return err(response, 503, 'wallet_proof_unavailable');
      }
      if (!consumed.ok) return err(response, 401, 'wallet_proof_failed', { reason: consumed.reason });
      if (!boundJkt) {
        clearXamanResumeCookie(request, response, 'veriproSignIn', requestId);
        return err(response, 403, 'wallet_not_linked');
      }
      const regExpiresAt = new Date(nowMs + WALLET_REG_PROOF_TTL_MS).toISOString();
      const sealed = encryptPrivateData({
        scope: VERIPRO_WALLET_REG_SCOPE,
        address: result.address,
        network,
        expiresAt: regExpiresAt,
        jti: randomUUID(),
        jkt: boundJkt,
      });
      const walletProofToken = WALLET_PROOF_PREFIX + Buffer.from(
        JSON.stringify({
          d: sealed.data.toString('base64url'),
          n: sealed.nonce.toString('base64url'),
          t: sealed.authTag.toString('base64url'),
        }),
        'utf8',
      ).toString('base64url');
      clearXamanResumeCookie(request, response, 'veriproSignIn', requestId);
      return err(response, 403, 'wallet_not_linked', {
        registration: {
          xrplAddress: result.address,
          walletProofToken,
          expiresAt: regExpiresAt,
        },
      });
    }
    if (member.status !== 'verified') {
      await portalStore.finishXamanRequest(record.id, 'not_linked', nowMs);
      return err(response, 403, 'member_not_verified');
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

    const applicationId = await veriproStore.ensureAnchorApplication(member, nowMs);
    const token = createSessionToken();
    const expiresAt = new Date(nowMs + SESSION_TTL_SECONDS * 1000).toISOString();
    try {
      await portalStore.createSession({
        tokenHash: hashSessionToken(token),
        applicationId,
        address: member.xrplAddress,
        expiresAt,
        authMethod: 'wallet',
      });
    } catch {
      return err(response, 503, 'veripro_unavailable');
    }
    clearXamanResumeCookie(request, response, 'veriproSignIn', requestId);
    return sendJson(response, 201, {
      network,
      session: { token, expiresAt, address: member.xrplAddress, authMethod: 'wallet' },
      member: {
        id: member.id,
        memberRole: member.memberRole,
        status: member.status,
        organizationName: member.organizationName,
        tradeCategory: member.tradeCategory,
      },
    });
  }

  async function handleLogout(request, response) {
    const token = extractMemberToken(request);
    if (!token) return err(response, 401, 'unauthorized');
    try {
      await portalStore.revokeSession(hashSessionToken(token), now());
    } catch {
      return err(response, 503, 'veripro_unavailable');
    }
    return sendJson(response, 200, { network, signedOut: true });
  }

  // --- Route handlers ---

  async function handleStatus(response) {
    return sendJson(response, 200, {
      network,
      wing: 'veripro',
      name: 'VeriPro Job Connector',
      tagline: 'Instant payment upon verified completion — 0% platform fees. Just pure payment.',
      gate: { allowed: true, reason: 'open' },
      memberRoles: [...MEMBER_ROLES],
      tradeCategories: [...TRADE_CATEGORIES],
      sourceWings: [...SOURCE_WINGS],
      publicRecordSources: [...PUBLIC_RECORD_SOURCES],
      shippingTiers: shippingTierCatalog(),
      defaultShippingTier: 'crew_dispatch',
      invariants: {
        zeroCustody: true,
        platformFeePercent: 0,
        releaseConditionPool: false,
        perNeedEscrow: true,
        escrowAfterAcceptOnly: true,
      },
    });
  }

  async function handleRegisterMember(request, response) {
    if (!emailSender || typeof emailSender.send !== 'function') {
      return err(response, 503, 'email_unavailable');
    }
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

    const memberRole = typeof body.memberRole === 'string' ? body.memberRole.trim().toLowerCase() : '';
    if (!MEMBER_ROLES.includes(memberRole)) {
      return err(response, 400, 'invalid_member_role', { field: 'memberRole' });
    }
    const tradeCategory = typeof body.tradeCategory === 'string' ? body.tradeCategory.trim().toLowerCase() : '';
    if (!TRADE_CATEGORIES.includes(tradeCategory)) {
      return err(response, 400, 'invalid_trade_category', { field: 'tradeCategory' });
    }
    const organizationName = safeText(body.organizationName, 'organizationName', 160);
    const jurisdiction = safeText(body.jurisdiction, 'jurisdiction', 120);
    let xrplAddress;
    let registrationProof = null;
    if (body.walletProofToken !== undefined && body.walletProofToken !== null && body.walletProofToken !== '') {
      if (typeof body.walletProofToken !== 'string' || !body.walletProofToken.startsWith(WALLET_PROOF_PREFIX) || body.walletProofToken.length > 1024) {
        return err(response, 401, 'wallet_proof_failed');
      }
      let proof;
      try {
        const raw = JSON.parse(Buffer.from(body.walletProofToken.slice(WALLET_PROOF_PREFIX.length), 'base64url').toString('utf8'));
        if (!raw || typeof raw.d !== 'string' || typeof raw.n !== 'string' || typeof raw.t !== 'string') {
          return err(response, 401, 'wallet_proof_failed');
        }
        proof = decryptPrivateData({
          private_data: Buffer.from(raw.d, 'base64url'),
          private_nonce: Buffer.from(raw.n, 'base64url'),
          private_auth_tag: Buffer.from(raw.t, 'base64url'),
        });
      } catch {
        return err(response, 401, 'wallet_proof_failed');
      }
      if (!proof || proof.scope !== VERIPRO_WALLET_REG_SCOPE || proof.network !== network || typeof proof.address !== 'string' || !xrpl.isValidClassicAddress(proof.address)) {
        return err(response, 401, 'wallet_proof_failed');
      }
      if (typeof proof.expiresAt !== 'string' || !(Date.parse(proof.expiresAt) > now())) {
        return err(response, 410, 'xaman_expired');
      }
      if (typeof proof.jti !== 'string' || !proof.jti || typeof proof.jkt !== 'string' || !proof.jkt) {
        return err(response, 401, 'wallet_proof_failed');
      }
      const device = await readDeviceProof(request, response, { required: true, expectedJkt: proof.jkt });
      if (!device) return undefined;
      registrationProof = { jti: proof.jti, expiresAt: proof.expiresAt };
      xrplAddress = proof.address;
      if (body.xrplAddress !== undefined && body.xrplAddress !== null && body.xrplAddress !== '') {
        const supplied = safeText(body.xrplAddress, 'xrplAddress', 64);
        if (supplied !== xrplAddress) {
          return err(response, 400, 'invalid_xrpl_address', { field: 'xrplAddress' });
        }
      }
    } else {
      if (body.xrplAddress === undefined || body.xrplAddress === null || body.xrplAddress === '') {
        return err(response, 400, 'missing_field', { field: 'xrplAddress' });
      }
      xrplAddress = safeText(body.xrplAddress, 'xrplAddress', 64);
      if (!xrpl.isValidClassicAddress(xrplAddress)) {
        return err(response, 400, 'invalid_xrpl_address', { field: 'xrplAddress' });
      }
    }
    if (controlledAddresses && controlledAddresses.has(xrplAddress)) {
      return err(response, 400, 'controlled_address_forbidden', { field: 'xrplAddress' });
    }

    const pr = body.publicRecord;
    if (!pr || typeof pr !== 'object' || Array.isArray(pr)) {
      return err(response, 400, 'invalid_field', { field: 'publicRecord' });
    }
    const source = typeof pr.source === 'string' ? pr.source.trim().toLowerCase() : '';
    if (!PUBLIC_RECORD_SOURCES.includes(source)) {
      return err(response, 400, 'invalid_public_record_source', { field: 'publicRecord.source' });
    }
    const recordId = safeText(pr.recordId, 'publicRecord.recordId', 120);
    const sourceUrl = parseSourceUrl(pr.sourceUrl);

    const emailRaw = typeof body.contactEmail === 'string'
      ? body.contactEmail.trim().toLowerCase()
      : (body.contactEmail && typeof body.contactEmail.address === 'string'
        ? body.contactEmail.address.trim().toLowerCase() : '');
    if (!EMAIL_RE.test(emailRaw) || emailRaw.length > 200) {
      return err(response, 400, 'invalid_email', { field: 'contactEmail' });
    }

    const screeningOk = await runScreening(response, {
      address: xrplAddress,
      name: organizationName,
      hitError: 'member_sanctions_hit',
    });
    if (!screeningOk) return undefined;

    const nowMs = now();
    const id = randomUUID();
    const rawChallenge = randomBytes(24).toString('hex');
    const challengeHash = sha256Hex(rawChallenge);
    const challengeExpiresAt = new Date(nowMs + EMAIL_CHALLENGE_TTL_MS).toISOString();

    const emailHash = sha256Hex(emailRaw.toLowerCase());
    if (!allowEmailSend(emailHash)) {
      return err(response, 429, 'too_many_codes');
    }

    if (registrationProof) {
      if (typeof veriproStore.consumeWalletProofJti !== 'function') return err(response, 503, 'wallet_proof_unavailable');
      let fresh;
      try {
        fresh = await veriproStore.consumeWalletProofJti(registrationProof.jti, registrationProof.expiresAt, now());
      } catch {
        return err(response, 503, 'wallet_proof_unavailable');
      }
      if (!fresh) return err(response, 401, 'wallet_proof_failed');
    }

    let created;
    try {
      created = await veriproStore.createMember({
      id,
      memberRole,
      organizationName,
      tradeCategory,
      jurisdiction,
      xrplAddress,
      applicationId: body.applicationId ? safeText(body.applicationId, 'applicationId', 80) : null,
      status: 'pending',
      publicRecord: {
        source,
        matchResult: 'unverified',
        recordId,
        ...(sourceUrl ? { sourceUrl } : {}),
      },
      contactEmail: {
        address: emailRaw,
        verified: false,
        verifiedAt: null,
      },
      emailChallengeHash: challengeHash,
      emailChallengeExpiresAt: challengeExpiresAt,
      sanctionsScreening: {
        result: 'clear',
        screenedAt: new Date(nowMs).toISOString(),
      },
    }, nowMs);
    } catch (error) {
      // Nothing was registered, so the proof stays usable on this phone.
      if (registrationProof && typeof veriproStore.releaseWalletProofJti === 'function') {
        await veriproStore.releaseWalletProofJti(registrationProof.jti).catch(() => undefined);
      }
      throw error;
    }

    if (created && created.conflict) {
      return err(response, 409, created.conflict);
    }

    let emailDelivery = 'pending_delivery';
    try {
      await emailSender.send({
        to: emailRaw,
        subject: 'VeriPro — verify your contact email',
        text: 'Verification token for ' + organizationName + ': ' + rawChallenge,
      });
      emailDelivery = 'sent';
    } catch {
      emailDelivery = 'delivery_failed';
    }

    return sendJson(response, 201, {
      network,
      member: presentMember(created),
      emailVerification: {
        delivery: emailDelivery,
        expiresAt: challengeExpiresAt,
      },
    });
  }

  async function handleListMembers(request, response, url) {
    if (!requireReviewer(request, response)) return undefined;
    const status = url.searchParams.get('status') || undefined;
    const tradeCategory = url.searchParams.get('tradeCategory') || undefined;
    const memberRole = url.searchParams.get('role') || undefined;
    const rows = await veriproStore.listMembers({ status, tradeCategory, memberRole });
    return sendJson(response, 200, { network, members: rows.map(presentMember) });
  }

  async function handleGetMember(request, response, id) {
    const caller = await authenticateCallerFirst(request, response);
    if (!caller) return undefined;
    const member = await veriproStore.getMember(id);
    if (!member) return err(response, 404, 'member_not_found');
    if (caller.kind === 'member' && (caller.member.id !== member.id || caller.ctx.session.address !== member.xrplAddress)) {
      return err(response, 403, 'wrong_wallet');
    }
    return sendJson(response, 200, { network, member: presentMember(member) });
  }

  async function handleVerifyEmail(request, response, id) {
    const member = await veriproStore.getMember(id);
    if (!member) return err(response, 404, 'member_not_found');
    const body = await readJson(request, response);
    if (!body) return undefined;
    exactFields(body, ['token']);
    const token = safeText(body.token, 'token', 128);
    if (!member.emailChallengeHash) {
      return err(response, 409, 'email_already_verified');
    }
    const nowMs = now();
    if (member.emailChallengeExpiresAt && Date.parse(member.emailChallengeExpiresAt) <= nowMs) {
      return err(response, 410, 'email_challenge_expired');
    }
    if (!timingSafeHexEqual(sha256Hex(token), member.emailChallengeHash)) {
      return err(response, 401, 'invalid_email_token');
    }
    const updated = await veriproStore.updateMember(id, {
      contactEmail: { verified: true, verifiedAt: new Date(nowMs).toISOString() },
      emailChallengeHash: null,
      emailChallengeExpiresAt: null,
    }, nowMs);
    return sendJson(response, 200, { network, member: presentMember(updated) });
  }

  async function handleVerifyMember(request, response, id) {
    const principal = requireReviewer(request, response);
    if (!principal) return undefined;
    const member = await veriproStore.getMember(id);
    if (!member) return err(response, 404, 'member_not_found');
    const body = await readJson(request, response);
    if (!body) return undefined;
    exactFields(body, VERIFY_REQUIRED, VERIFY_OPTIONAL);

    const decision = typeof body.decision === 'string' ? body.decision.trim().toLowerCase() : '';
    if (!['approve', 'reject', 'suspend'].includes(decision)) {
      return err(response, 400, 'invalid_decision', { field: 'decision' });
    }
    const nowMs = now();
    if (decision === 'reject' || decision === 'suspend') {
      const reason = body.reason ? safeText(body.reason, 'reason', 300) : decision;
      const updated = await veriproStore.updateMember(id, {
        status: decision === 'reject' ? 'rejected' : 'suspended',
        rejectionReason: reason,
        verifiedBy: principal.id || principal.name || 'reviewer',
      }, nowMs);
      return sendJson(response, 200, { network, member: presentMember(updated) });
    }

    const nextPr = {
      ...member.publicRecord,
      ...(body.publicRecord && typeof body.publicRecord === 'object' ? {
        matchResult: body.publicRecord.matchResult || member.publicRecord.matchResult,
        ...(body.publicRecord.sourceUrl !== undefined ? { sourceUrl: parseSourceUrl(body.publicRecord.sourceUrl) } : {}),
      } : {}),
    };
    const nextEmail = {
      ...member.contactEmail,
      ...(body.contactEmail && typeof body.contactEmail === 'object' && body.contactEmail.verified === true
        ? { verified: true, verifiedAt: member.contactEmail.verifiedAt || new Date(nowMs).toISOString() } : {}),
    };

    if (nextPr.matchResult !== 'matched') {
      return err(response, 409, 'public_record_not_matched');
    }
    if (!nextEmail.verified) {
      return err(response, 409, 'contact_email_not_verified');
    }

    const screeningOk = await runScreening(response, {
      address: member.xrplAddress,
      name: member.organizationName,
      hitError: 'member_sanctions_hit',
    });
    if (!screeningOk) return undefined;

    const approved = await veriproStore.updateMember(id, {
      status: 'verified',
      publicRecord: nextPr,
      contactEmail: nextEmail,
      sanctionsScreening: { result: 'clear', screenedAt: new Date(nowMs).toISOString() },
      verifiedBy: principal.id || principal.name || 'reviewer',
      verifiedAt: new Date(nowMs).toISOString(),
      rejectionReason: null,
    }, nowMs);
    const applicationId = await veriproStore.ensureAnchorApplication(approved, nowMs);
    const finalMember = await veriproStore.getMember(id);
    if (finalMember && !finalMember.applicationId) finalMember.applicationId = applicationId;
    return sendJson(response, 200, { network, member: presentMember(finalMember || approved) });
  }

  async function handleCreateJob(request, response) {
    const caller = await authenticateCallerFirst(request, response);
    if (!caller) return undefined;
    const body = await readJson(request, response);
    if (!body) return undefined;
    exactFields(body, JOB_REQUIRED, JOB_OPTIONAL);

    const posterMemberId = safeText(body.posterMemberId, 'posterMemberId', 80);
    if (!UUID_RE.test(posterMemberId)) return err(response, 400, 'invalid_field', { field: 'posterMemberId' });
    const poster = await veriproStore.getMember(posterMemberId.toLowerCase());
    if (!poster) return err(response, 404, 'member_not_found');
    if (poster.status !== 'verified') return err(response, 403, 'member_not_verified');
    if (caller.kind === 'member' && (caller.member.id !== poster.id || caller.ctx.session.address !== poster.xrplAddress)) {
      return err(response, 403, 'wrong_wallet');
    }
    const auth = caller.kind === 'reviewer'
      ? { kind: 'reviewer', actor: { account: poster.xrplAddress, method: 'reviewer' }, principal: caller.principal, member: poster }
      : { kind: 'member', actor: { account: caller.ctx.session.address, method: caller.ctx.session.authMethod || 'wallet' }, ctx: caller.ctx, member: caller.member };

    const tradeCategory = typeof body.tradeCategory === 'string' ? body.tradeCategory.trim().toLowerCase() : '';
    if (!TRADE_CATEGORIES.includes(tradeCategory)) {
      return err(response, 400, 'invalid_trade_category', { field: 'tradeCategory' });
    }
    const sourceWing = body.sourceWing ? String(body.sourceWing).trim().toLowerCase() : 'veripro';
    if (!SOURCE_WINGS.includes(sourceWing)) {
      return err(response, 400, 'invalid_source_wing', { field: 'sourceWing' });
    }
    const jobTitle = safeText(body.jobTitle, 'jobTitle', 160);
    const jurisdiction = safeText(body.jurisdiction, 'jurisdiction', 120);
    const scopeSummary = safeText(body.scopeSummary, 'scopeSummary', 1000);
    const amountUsd = parseAmountUsd(body.amountUsd);
    const amountUsdCents = Math.round(amountUsd * 100);

    const nowMs = now();
    const shippingTier = body.shippingTier || defaultTierForTrade(tradeCategory);
    const snap = snapshotForTier(shippingTier);

    const applicationId = await veriproStore.ensureAnchorApplication(poster, nowMs);

    // Anchor the shared charity_needs row with explicit XRP unit price (no fake hardcoded FX rate).
    // Vendor address starts as the poster's verified address while job_status='open'; EscrowCreate
    // stays blocked by guardSharedProJob until a verified pro taps Accept and binds their own wallet.
    const validated = validateNeedInput({
      item: jobTitle,
      quantity: body.quantity,
      unitPriceXrp: typeof body.unitPriceXrp === 'number' ? String(body.unitPriceXrp) : body.unitPriceXrp,
      currency: body.currency || 'XRP',
      amountUsdCents,
      vendorName: 'Open — awaiting verified pro acceptance',
      vendorAddress: poster.xrplAddress,
      ...(body.vendorDestinationTag !== undefined ? { vendorDestinationTag: body.vendorDestinationTag } : {}),
      description: scopeSummary,
      listingExpiresAt: body.listingExpiresAt,
      cancelAfterDays: body.cancelAfterDays,
      shippingTier: snap.shippingTier,
      tradeCategory,
      ...(body.postalCode !== undefined ? { postalCode: body.postalCode } : {}),
    }, { nowMs, controlledAddresses });

    const needId = randomUUID();
    const createdNeed = await portalStore.createNeed({
      id: needId,
      ...validated,
      applicationId,
    }, auth.actor, { nowMs, veriproPosterId: poster.id });

    if (createdNeed && createdNeed.conflict === 'member_not_found') {
      return err(response, 404, 'member_not_found');
    }
    if (!createdNeed || createdNeed.limit) {
      return err(response, 409, 'need_limit_reached');
    }

    const job = await veriproStore.createJob({
      needId: createdNeed.id,
      posterMemberId: poster.id,
      acceptedProId: null,
      sourceWing,
      tradeCategory,
      jobTitle,
      jurisdiction,
      scopeSummary,
      amountUsd,
      jobStatus: 'open',
    }, nowMs);

    if (job && job.conflict === 'member_not_found') {
      return err(response, 404, 'member_not_found');
    }
    if (job && job.conflict) {
      return err(response, 409, job.conflict);
    }

    return sendJson(response, 201, {
      network,
      job: await jobView(job, createdNeed, poster, null, nowMs),
    });
  }

  async function publicCharityForNeed(need) {
    if (!need || !need.applicationId) return null;
    if (typeof resolveCharity === 'function') {
      const app = await resolveCharity(need.applicationId);
      if (!app || app.kind !== 'charity' || app.status !== 'verified' || app.public_listing !== true || app.flagged_at) return null;
      const raw = app.xrpl_account || app.xrplAccount || app.walletAddress || null;
      return {
        id: need.applicationId,
        name: app.public_name || app.publicName || null,
        walletAddress: toClassicAddress(raw),
        bio: presentBio(app.public_bio || app.bio || null),
      };
    }
    if (portalStore && typeof portalStore.listPublicNeeds === 'function') {
      const rows = await portalStore.listPublicNeeds({ nowMs: now(), charityId: need.applicationId });
      const row = rows.find((r) => r.id === need.id);
      return row ? row.charity : null;
    }
    return null;
  }

  // Public reads remain public with an absent or expired session; only a valid wallet
  // session of the claiming member can reveal a protected charity.
  async function sessionViewingMember(request) {
    if (!request) return null;
    const token = extractMemberToken(request);
    if (!token || !portalStore || typeof portalStore.getSession !== 'function') return null;
    const session = await portalStore.getSession(hashSessionToken(token), now());
    if (!session || (session.authMethod && session.authMethod !== 'wallet')) return null;
    return await veriproStore.getMemberByAddress(session.address) || null;
  }

  async function viewingMemberId(request) {
    const member = await sessionViewingMember(request);
    return canViewDetails(member) ? member.id : null;
  }

  function decodeJobsCursor(cursor) {
    if (!cursor) return null;
    if (cursor.length > 200 || !/^[A-Za-z0-9_-]+$/.test(cursor)) return false;
    try {
      const c = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
      if (!Array.isArray(c) || c.length !== 3) return false;
      const [group, created, id] = c;
      if ((group !== 0 && group !== 1) || !Number.isFinite(created) || typeof id !== 'string' || !UUID_RE.test(id)) return false;
      return { group, created, id };
    } catch {
      return false;
    }
  }

  function compareJobs(a, b) {
    if (a.group !== b.group) return a.group - b.group;
    if (a.created !== b.created) return b.created - a.created;
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  }

  const jobReads = createSlidingWindow({ windowMs: 60_000, now, maxKeys: 10_000 });
  const releaseRequests = createSlidingWindow({ windowMs: 60_000, now, maxKeys: 10_000 });
  async function jobReadLimited(request, response) {
    if (!request || !extractMemberToken(request)) return false;
    const member = await sessionViewingMember(request);
    if (!member) return false;
    const hit = jobReads.hit(String(member.id), 300);
    if (hit.allowed) return false;
    claimRateLimited(response, hit);
    return true;
  }

  async function handleListJobs(response, url, request = null) {
    if (await jobReadLimited(request, response)) return undefined;
    const nowMs = now();
    const rawLimit = url.searchParams.get('limit');
    const limit = rawLimit === null ? 50 : (/^[0-9]+$/.test(rawLimit) ? Number(rawLimit) : NaN);
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) return err(response, 400, 'invalid_field', { field: 'limit' });
    const rawCursor = url.searchParams.get('cursor');
    const cursor = decodeJobsCursor(rawCursor);
    if (cursor === false) return err(response, 400, 'invalid_cursor');

    const tradeCategory = url.searchParams.get('tradeCategory') || undefined;
    const jobStatus = url.searchParams.get('status') || undefined;
    const sourceWing = url.searchParams.get('sourceWing') || undefined;
    const jurisdiction = url.searchParams.get('jurisdiction') || undefined;
    const query = url.searchParams.get('q') || undefined;
    const posterMemberId = url.searchParams.get('posterMemberId') || undefined;
    const acceptedProId = url.searchParams.get('acceptedProId') || undefined;
    const includeCharity = (!sourceWing || sourceWing === 'verichar') && !posterMemberId
      && portalStore && typeof portalStore.listPublicNeeds === 'function';

    let [allJobs, publicNeeds, viewer] = await Promise.all([
      veriproStore.listJobs({ tradeCategory, jobStatus, sourceWing, posterMemberId, acceptedProId }),
      includeCharity ? portalStore.listPublicNeeds({ nowMs }) : [],
      viewingMember(request),
    ]);
    const viewerMemberId = viewer ? viewer.id : null;
    const matchingViewer = viewer && PRO_ACCEPT_ROLES.includes(viewer.memberRole) ? viewer : null;
    const feedMember = viewer || await sessionViewingMember(request);
    if (feedMember && PRO_ACCEPT_ROLES.includes(feedMember.memberRole) && !canViewDetails(feedMember)) {
      const memberStatus = feedMember.publicRecord && feedMember.publicRecord.matchResult === 'revoked'
        ? 'revoked' : feedMember.status;
      const status = { memberStatus, message: 'Status: ' + memberStatus };
      if (memberStatus !== 'pending' && memberStatus !== 'rejected') {
        return sendJson(response, 200, { network, jobs: [], nextCursor: null, ...status });
      }
      // Pending and rejected members retain a masked view of their own accepted jobs.
      const stamp = (v) => {
        const t = new Date(v).getTime();
        return Number.isFinite(t) ? t : 0;
      };
      const mine = (await veriproStore.listJobs({ acceptedProId: feedMember.id }))
        .filter((job) => sameMember(job.acceptedProId, feedMember.id));
      const candidates = mine.map((job) => ({ group: 0, created: stamp(job.createdAt), id: job.needId, job }));
      const seen = new Set(mine.map((job) => job.needId));
      if (portalStore && typeof portalStore.listClaimedNeedsByMember === 'function') {
        const claimed = await portalStore.listClaimedNeedsByMember({ memberId: feedMember.id, address: feedMember.xrplAddress });
        for (const row of claimed) {
          if (!seen.has(row.id) && charityClaimedBy(row, feedMember)) {
            seen.add(row.id);
            candidates.push({ group: 1, created: stamp(row.createdAt), id: row.id, row });
          }
        }
      }
      candidates.sort(compareJobs);
      const remaining = cursor ? candidates.filter((c) => compareJobs(c, cursor) > 0) : candidates;
      const page = remaining.slice(0, limit);
      const nextCursor = remaining.length > limit ? Buffer.from(JSON.stringify([page[page.length - 1].group, page[page.length - 1].created, page[page.length - 1].id])).toString('base64url') : null;
      const jobs = [];
      for (const c of page) {
        const need = c.job ? await portalStore.getNeed(c.job.needId) : c.row;
        const view = c.job
          ? await jobView(c.job, need, null, null, nowMs)
          : await charityNeedJobView(c.row, c.row.charity, null, nowMs, null);
        jobs.push(previewJob(view, need));
      }
      return sendJson(response, 200, { network, jobs, nextCursor, ...status });
    }

    // A member keeps access to their own accepted jobs regardless of discovery filters.
    const acceptedByViewer = (job) => Boolean(viewer && job && sameMember(job.acceptedProId, viewer.id));
    if (viewer) {
      if (tradeCategory || jobStatus || sourceWing || posterMemberId || acceptedProId) {
        const mine = await veriproStore.listJobs({ acceptedProId: viewer.id });
        const ids = new Set(allJobs.map((job) => job.needId));
        allJobs = allJobs.concat(mine.filter((job) => acceptedByViewer(job) && !ids.has(job.needId)));
      }
      if (portalStore && typeof portalStore.listClaimedNeedsByMember === 'function') {
        const mine = await portalStore.listClaimedNeedsByMember({ memberId: viewer.id, address: viewer.xrplAddress });
        const ids = new Set(publicNeeds.map((row) => row.id));
        publicNeeds = publicNeeds.concat(mine.filter((row) => charityClaimedBy(row, viewer) && !ids.has(row.id)));
      }
    }

    const stamp = (v) => {
      const t = new Date(v).getTime();
      return Number.isFinite(t) ? t : 0;
    };
    const jobs = [];
    const nativeSearchNeeds = new Map();
    for (const job of allJobs) {
      const own = nativeDetailsVisible(job, viewer);
      if (acceptedByViewer(job)) {
        jobs.push(job);
        continue;
      }
      if (matchingViewer && !own && !matchesProfile(matchingViewer, job.tradeCategory)) continue;
      if (matchingViewer && !own && !matchesPayout(matchingViewer, job.amountUsd)) continue;
      if (!own && (posterMemberId || acceptedProId)) continue;
      if (query || jurisdiction) {
        let need = null;
        if (!own && portalStore) {
          if (!nativeSearchNeeds.has('loaded')) {
            nativeSearchNeeds.set('loaded', true);
            const ids = allJobs.map((j) => j.needId);
            const rows = typeof portalStore.getNeeds === 'function'
              ? await portalStore.getNeeds(ids) : await Promise.all(ids.map((id) => portalStore.getNeed(id)));
            for (const n of rows.filter(Boolean)) nativeSearchNeeds.set(n.id, n);
          }
          need = nativeSearchNeeds.get(job.needId) || null;
        }
        const postal = need && need.postalCode ? need.postalCode : '';
        if (jurisdiction) {
          const place = own ? job.jurisdiction : postal;
          if (!String(place || '').toLowerCase().includes(jurisdiction.toLowerCase())) continue;
        }
        if (query) {
          const hay = (own
            ? [job.jobTitle, job.scopeSummary, job.jurisdiction, job.tradeCategory, postal]
            : [need ? String(need.quantity) + ' × ' + String(need.item) : job.jobTitle, job.tradeCategory, postal]
          ).join(' ').toLowerCase();
          if (!hay.includes(query.toLowerCase())) continue;
        }
      }
      jobs.push(job);
    }
    const seenIds = new Set(allJobs.map((j) => j.needId));
    let candidates = jobs.map((job) => ({ group: 0, created: stamp(job.createdAt), id: job.needId, job }));
    const charityRows = publicNeeds.filter((row) => !seenIds.has(row.id));

    // Only charity status depends on escrow state before pagination.
    const statusEscrows = new Map();
    if (jobStatus && deliveryStore && charityRows.length) {
      const ids = charityRows.map((r) => r.id);
      const list = typeof deliveryStore.listAllEscrowsForNeeds === 'function'
        ? await deliveryStore.listAllEscrowsForNeeds(ids) : await deliveryStore.listEscrowsForNeeds(ids);
      for (const e of list) if (!statusEscrows.has(e.needId)) statusEscrows.set(e.needId, []);
      for (const e of list) statusEscrows.get(e.needId).push(e);
    }

    const consentCache = new Map();
    const qLower = query ? query.toLowerCase() : '';
    const jurLower = jurisdiction ? jurisdiction.toLowerCase() : '';
    for (const row of charityRows) {
      const category = needTrade(row);
      const own = charityClaimedBy(row, viewer);
      if (own && row.vendorAddress) {
        const native = viewer && (tradeCategory || jobStatus || sourceWing || posterMemberId || acceptedProId)
          && typeof veriproStore.getJob === 'function' ? await veriproStore.getJob(row.id) : null;
        if (!native) candidates.push({ group: 1, created: stamp(row.createdAt), id: row.id, row });
        continue;
      }
      if (matchingViewer && !own && !matchesProfile(matchingViewer, category)) continue;
      if (matchingViewer && !own && !matchesPayout(matchingViewer, row.amountUsdCents == null ? null : Number(row.amountUsdCents) / 100)) continue;
      if (tradeCategory && tradeCategory !== category) continue;
      if (acceptedProId && (!own || row.claimedByMemberId !== acceptedProId)) continue;
      if (jobStatus) {
        const es = statusEscrows.get(row.id) || [];
        const escrow = es.find((e) => e.status === 'funded' || e.status === 'released') || es[0] || null;
        let status = row.vendorAddress ? 'accepted' : 'open';
        if (row.status === 'withdrawn') status = 'cancelled';
        else if (escrow && escrow.status === 'released') status = 'completed';
        else if (escrow && escrow.status === 'funded') status = 'funded';
        if (status !== jobStatus) continue;
      }
      const bio = row.charity && row.charity.bio;
      let place = 'Verified charity need';
      if (bio) {
        const parts = [bio.city, bio.region, bio.areaOnly ? null : bio.postalCode].filter(Boolean);
        if (parts.length) place = parts.join(', ');
      }
      let visible = own;
      if (visible && bio && bio.areaOnly) visible = await confidentialityForRead(viewerMemberId, consentCache);
      const postal = visible || !bio || !bio.areaOnly ? charityPostalCode(row, row.charity) : null;
      if (jurLower && !(String(visible ? place : '') + ' ' + String(postal || '')).toLowerCase().includes(jurLower)) continue;
      if (qLower) {
        const title = String(row.quantity) + ' × ' + String(row.item);
        const hay = (visible
          ? [title, row.description, (row.charity && row.charity.name) || 'Verified charity', place, postal || '', category]
          : [title, category, postal || '']
        ).join(' ').toLowerCase();
        if (!hay.includes(qLower)) continue;
      }
      candidates.push({ group: 1, created: stamp(row.createdAt), id: row.id, row });
    }

    candidates.sort(compareJobs);
    if (cursor) candidates = candidates.filter((c) => compareJobs(c, cursor) > 0);
    const page = candidates.slice(0, limit);
    const last = page[page.length - 1];
    const nextCursor = candidates.length > limit
      ? Buffer.from(JSON.stringify([last.group, last.created, last.id])).toString('base64url') : null;

    const nativeIds = page.filter((c) => c.group === 0).map((c) => c.id);
    const memberIds = [];
    for (const c of page) {
      if (c.group === 0) {
        memberIds.push(c.job.posterMemberId);
        if (c.job.acceptedProId) memberIds.push(c.job.acceptedProId);
      } else if (c.row.claimedByMemberId) memberIds.push(c.row.claimedByMemberId);
    }
    const uniqueMembers = [...new Set(memberIds.filter(Boolean))];
    const [nativeNeeds, memberList, preloaded] = await Promise.all([
      nativeIds.length
        ? (typeof portalStore.getNeeds === 'function' ? portalStore.getNeeds(nativeIds) : Promise.all(nativeIds.map((id) => portalStore.getNeed(id))))
        : [],
      uniqueMembers.length
        ? (typeof veriproStore.getMembers === 'function' ? veriproStore.getMembers(uniqueMembers) : Promise.all(uniqueMembers.map((id) => veriproStore.getMember(id))))
        : [],
      preloadJobData(page.map((c) => c.id)),
    ]);
    const needsById = new Map(nativeNeeds.filter(Boolean).map((n) => [n.id, n]));
    const membersById = new Map(memberList.filter(Boolean).map((m) => [m.id, m]));
    const out = [];
    for (const c of page) {
      if (c.group === 0) {
        const job = c.job;
        const need = needsById.get(job.needId) || null;
        const view = await jobView(job, need, membersById.get(job.posterMemberId) || null,
          job.acceptedProId ? membersById.get(job.acceptedProId) || null : null, nowMs, preloaded);
        out.push(nativeDetailsVisible(job, viewer) ? view : previewJob(view, need));
      } else {
        const row = c.row;
        out.push(await charityNeedJobView(row, row.charity,
          row.claimedByMemberId ? membersById.get(row.claimedByMemberId) || null : null, nowMs, viewerMemberId, preloaded));
      }
    }
    return sendJson(response, 200, { network, jobs: out, nextCursor });
  }

  async function handleGetJob(response, needId, request = null) {
    if (await jobReadLimited(request, response)) return undefined;
    const nowMs = now();
    const job = await veriproStore.getJob(needId);
    if (job) {
      const [need, poster, pro, viewer] = await Promise.all([
        portalStore.getNeed(needId),
        veriproStore.getMember(job.posterMemberId),
        job.acceptedProId ? veriproStore.getMember(job.acceptedProId) : null,
        viewingMember(request),
      ]);
      if (!need) return err(response, 404, 'job_not_found');
      const own = nativeDetailsVisible(job, viewer);
      const signedIn = viewer || await sessionViewingMember(request);
      if (signedIn && PRO_ACCEPT_ROLES.includes(signedIn.memberRole) && !own && !sameMember(job.acceptedProId, signedIn.id)) {
        if (!canViewDetails(signedIn) || !matchesProfile(signedIn, job.tradeCategory)) {
          return err(response, 404, 'job_not_found');
        }
      }
      const view = await jobView(job, need, poster, pro, nowMs);
      return sendJson(response, 200, { network, job: own ? view : previewJob(view, need) });
    }
    const need = portalStore ? await portalStore.getNeed(needId) : null;
    if (!need || need.status === 'draft') return err(response, 404, 'job_not_found');
    const charityInfo = await publicCharityForNeed(need);
    if (!charityInfo) return err(response, 404, 'job_not_found');
    const [pro, viewer] = await Promise.all([
      need.claimedByMemberId ? veriproStore.getMember(need.claimedByMemberId) : null,
      viewingMember(request),
    ]);
    const signedIn = viewer || await sessionViewingMember(request);
    if (signedIn && PRO_ACCEPT_ROLES.includes(signedIn.memberRole) && !charityClaimedBy(need, signedIn)) {
      if (!canViewDetails(signedIn) || !matchesProfile(signedIn, needTrade(need))) {
        return err(response, 404, 'job_not_found');
      }
    }
    return sendJson(response, 200, {
      network,
      job: await charityNeedJobView(need, charityInfo, pro, nowMs, viewer ? viewer.id : null),
    });
  }

  async function resolveAcceptingPro(caller, body, response) {
    let pro = null;
    let actor = null;
    if (caller.kind === 'reviewer') {
      const proId = body.proMemberId ? safeText(body.proMemberId, 'proMemberId', 80).toLowerCase() : '';
      if (!UUID_RE.test(proId)) { err(response, 400, 'missing_field', { field: 'proMemberId' }); return null; }
      pro = await veriproStore.getMember(proId);
      if (!pro) { err(response, 404, 'member_not_found'); return null; }
      actor = { account: pro.xrplAddress, method: 'wallet' };
    } else {
      pro = caller.member;
      if (body.proMemberId && body.proMemberId.toLowerCase() !== pro.id) {
        err(response, 403, 'wrong_wallet');
        return null;
      }
      actor = { account: caller.ctx.session.address, method: caller.ctx.session.authMethod || 'wallet' };
    }
    if (pro.status !== 'verified') { err(response, 403, 'member_not_verified'); return null; }
    if (!PRO_ACCEPT_ROLES.includes(pro.memberRole)) { err(response, 403, 'pro_role_required'); return null; }
    if (!xrpl.isValidClassicAddress(pro.xrplAddress)) { err(response, 400, 'invalid_vendor_address'); return null; }
    if (controlledAddresses.has(pro.xrplAddress)) { err(response, 400, 'custodial_address_rejected'); return null; }
    const screeningOk = await runScreening(response, {
      address: pro.xrplAddress,
      name: pro.organizationName,
      hitError: 'pro_sanctions_hit',
    });
    if (!screeningOk) return null;
    return { pro, actor };
  }


  async function needsConfidentiality(need, charity, job) {
    if (!job) return Boolean(charity && charity.bio && charity.bio.areaOnly);
    if (!need || !need.applicationId || typeof resolveCharity !== 'function') return false;
    const app = await resolveCharity(need.applicationId);
    return protectedApplication(app);
  }

  const confidentialityReads = createSlidingWindow({ windowMs: 60_000, now, maxKeys: 10_000 });
  const confidentialityWrites = createSlidingWindow({ windowMs: 60_000, now, maxKeys: 10_000 });

  function acceptanceView(record) {
    return record ? {
      version: record.version,
      text: record.text,
      textSha256: record.textSha256,
      acceptedAt: new Date(record.acceptedAt).toISOString(),
      platform: record.platform,
    } : null;
  }

  async function handleConfidentiality(request, response) {
    const ctx = await resolveMemberWalletSession(request, response);
    if (!ctx) return undefined;
    const { member, session } = ctx;
    const writing = request.method === 'POST';
    const hit = writing
      ? confidentialityWrites.hit(String(member.id), 10)
      : confidentialityReads.hit(String(member.id), 60);
    if (!hit.allowed) return claimRateLimited(response, hit);
    if (typeof veriproStore.getConfidentialityAcceptance !== 'function'
        || typeof veriproStore.recordConfidentialityAcceptance !== 'function') {
      return err(response, 503, 'veripro_unavailable');
    }
    if (!writing) {
      const current = await veriproStore.getConfidentialityAcceptance(member.id, agreement.version, agreement.textSha256);
      const accepted = Boolean(current && isCurrentAcceptance(current, member.id, agreement) && current.account === member.xrplAddress);
      const record = accepted ? current : await veriproStore.getConfidentialityAcceptance(member.id);
      return sendJson(response, 200, {
        network,
        accepted,
        current: {
          version: agreement.version,
          effectiveDate: agreement.effectiveDate,
          text: agreement.text,
          textSha256: agreement.textSha256,
        },
        acceptance: acceptanceView(record),
      });
    }
    const body = await readJson(request, response);
    if (!body) return undefined;
    exactFields(body, ['agreed', 'version', 'textSha256', 'platform']);
    if (body.agreed !== true) return err(response, 400, 'invalid_field', { field: 'agreed' });
    if (!['web', 'android', 'ios', 'mobile'].includes(body.platform)) {
      return err(response, 400, 'invalid_field', { field: 'platform' });
    }
    if (body.version !== agreement.version || body.textSha256 !== agreement.textSha256) {
      return err(response, 409, 'confidentiality_version_changed', { version: agreement.version });
    }
    const saved = await veriproStore.recordConfidentialityAcceptance({
      memberId: member.id,
      account: session.address,
      version: agreement.version,
      textSha256: agreement.textSha256,
      text: agreement.text,
      acceptedAt: new Date(now()).toISOString(),
      platform: body.platform,
    });
    if (!saved) return err(response, 403, 'member_not_verified');
    if (saved.account !== session.address || !isCurrentAcceptance(saved, member.id, agreement)) {
      return err(response, 409, 'confidentiality_required');
    }
    return sendJson(response, 200, { network, accepted: true, acceptance: acceptanceView(saved) });
  }

  const payoutReads = createSlidingWindow({ windowMs: 60_000, now, maxKeys: 10_000 });
  const payoutWrites = createSlidingWindow({ windowMs: 60_000, now, maxKeys: 10_000 });

  function payoutView(member) {
    return {
      payoutMinUsd: member.payoutMinUsd ?? null,
      payoutMaxUsd: member.payoutMaxUsd ?? null,
    };
  }

  function parsePayoutPreference(value, field) {
    if (value === null || value === undefined) return null;
    let n = value;
    if (typeof value === 'string') {
      const s = value.trim();
      n = /^(?:\d+(?:\.\d*)?|\.\d+)$/.test(s) ? Number(s) : NaN;
    }
    if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) {
      throw new VeriProError('invalid_payout_range', 400, { field });
    }
    return n === 0 ? 0 : n;
  }

  async function handlePayoutRange(request, response) {
    const ctx = await resolveMemberWalletSession(request, response);
    if (!ctx) return undefined;
    const { member } = ctx;
    if (!PRO_ACCEPT_ROLES.includes(member.memberRole)) return err(response, 403, 'pro_role_required');
    const writing = request.method === 'POST';
    const hit = writing
      ? payoutWrites.hit(String(member.id), 30)
      : payoutReads.hit(String(member.id), 60);
    if (!hit.allowed) return claimRateLimited(response, hit);
    if (!writing) return sendJson(response, 200, { network, ...payoutView(member) });
    if (typeof veriproStore.setPayoutRange !== 'function') return err(response, 503, 'veripro_unavailable');
    const body = await readJson(request, response);
    if (!body) return undefined;
    exactFields(body, [], ['payoutMinUsd', 'payoutMaxUsd']);
    if (!Object.hasOwn(body, 'payoutMinUsd') && !Object.hasOwn(body, 'payoutMaxUsd')) {
      return err(response, 400, 'invalid_payout_range');
    }
    // The submitted pair replaces the saved preference; null leaves that side unlimited.
    const payoutMinUsd = parsePayoutPreference(body.payoutMinUsd, 'payoutMinUsd');
    const payoutMaxUsd = parsePayoutPreference(body.payoutMaxUsd, 'payoutMaxUsd');
    if (payoutMinUsd !== null && payoutMaxUsd !== null && payoutMinUsd > payoutMaxUsd) {
      return err(response, 400, 'invalid_payout_range');
    }
    const saved = await veriproStore.setPayoutRange(member.id, { payoutMinUsd, payoutMaxUsd }, now());
    if (!saved) return err(response, 403, 'member_not_verified');
    return sendJson(response, 200, { network, ...payoutView(saved) });
  }

  /**
   * Atomically claim one need (either a native VeriPro job or an open charity need).
   * Returns { ok: true, job } or { ok: false, status, code, extra }.
   */
  async function claimOneNeed(needId, pro, actor, nowMs) {
    const job = await veriproStore.getJob(needId);
    const need = await portalStore.getNeed(needId);
    if (!job && (!need || need.status === 'draft')) {
      return { ok: false, status: 404, code: 'job_not_found', extra: { needId } };
    }
    const publicCharity = job ? null : await publicCharityForNeed(need);
    if (!job && !publicCharity) {
      return { ok: false, status: 404, code: 'job_not_found', extra: { needId } };
    }
    if (!need || need.status !== 'open') {
      return { ok: false, status: 409, code: 'job_not_open', extra: { needId } };
    }

    const currentPro = await veriproStore.getMember(pro.id);
    if (!canViewDetails(currentPro)) {
      return { ok: false, status: 403, code: 'member_not_verified', extra: { needId } };
    }
    pro = currentPro;
    const category = job ? job.tradeCategory : needTrade(need);
    if (!matchesProfile(pro, category)) {
      return { ok: false, status: 403, code: 'job_profile_mismatch', extra: { needId } };
    }
    if (await needsConfidentiality(need, publicCharity, job)) {
      let agreed = false;
      try {
        agreed = await confidentialityFor(pro.id);
      } catch {
        return { ok: false, status: 503, code: 'veripro_unavailable', extra: { needId } };
      }
      if (!agreed) {
        return {
          ok: false, status: 409, code: 'confidentiality_required',
          extra: { needId, version: agreement.version },
        };
      }
    }

    if (job) {
      if (pro.id === job.posterMemberId) {
        return { ok: false, status: 409, code: 'cannot_accept_own_job', extra: { needId } };
      }
      const accepted = await veriproStore.acceptJob(needId, pro.id, nowMs);
      if (!accepted) return { ok: false, status: 404, code: 'job_not_found', extra: { needId } };
      if (accepted.conflict) {
        return {
          ok: false, status: 409, code: accepted.conflict,
          extra: { needId, jobStatus: accepted.jobStatus },
        };
      }
      let updatedNeed = null;
      let bindFailed = false;
      try {
        updatedNeed = await portalStore.updateNeed(
          needId,
          need.applicationId,
          { vendorName: pro.organizationName, vendorAddress: pro.xrplAddress },
          actor,
          nowMs,
          { statuses: ['open'], bindVeriProMember: pro.id },
        );
        bindFailed = !updatedNeed || updatedNeed.conflict || updatedNeed.vendorAddress !== pro.xrplAddress;
      } catch {
        bindFailed = true;
      }
      if (bindFailed) {
        if (typeof veriproStore.releaseAcceptance === 'function') {
          await veriproStore.releaseAcceptance(needId, pro.id, nowMs);
        }
        return {
          ok: false, status: 409, code: 'vendor_bind_failed',
          extra: { needId, reason: 'The XRPL wallet of the accepted professional could not be bound to this job. Acceptance was rolled back.' },
        };
      }
      const poster = await veriproStore.getMember(job.posterMemberId);
      return { ok: true, job: await jobView(accepted, updatedNeed, poster, pro, nowMs) };
    }

    // Open charity need (no veripro_jobs row): zero-custody guard ensures the charity
    // can never claim its own need, then claimNeed binds the pro's wallet atomically.
    const charityClassic = publicCharity.walletAddress || toClassicAddress(publicCharity.account);
    if (!charityClassic) {
      return { ok: false, status: 409, code: 'charity_wallet_unavailable', extra: { needId } };
    }
    if (pro.xrplAddress === charityClassic) {
      return { ok: false, status: 409, code: 'vendor_is_charity', extra: { needId } };
    }
    const claimed = await portalStore.claimNeed(
      needId,
      { vendorName: pro.organizationName, vendorAddress: pro.xrplAddress, claimedByMemberId: pro.id, tradeCategory: pro.tradeCategory },
      actor,
      nowMs,
    );
    if (!claimed) return { ok: false, status: 404, code: 'job_not_found', extra: { needId } };
    if (claimed.conflict) {
      const code = claimed.conflict === 'need_already_claimed' ? 'job_already_accepted' : claimed.conflict;
      return { ok: false, status: code === 'job_profile_mismatch' ? 403 : 409, code, extra: { needId, ...(claimed.status ? { status: claimed.status } : {}) } };
    }
    return { ok: true, job: await charityNeedJobView(claimed, publicCharity, pro, nowMs, pro.id) };
  }

  const claimRequests = createSlidingWindow({ windowMs: 60_000, now, maxKeys: 10_000 });
  function allowClaimRequest(caller, pro) {
    return claimRequests.hit(String(pro.id || (caller.kind === 'member' ? caller.member.id : '')), 20);
  }
  function claimRateLimited(response, hit) {
    response.setHeader('retry-after', String(Math.max(1, Math.ceil(hit.resetMs / 1000))));
    return err(response, 429, 'rate_limited');
  }

  async function handleAcceptJob(request, response, needId) {
    const caller = await authenticateCallerFirst(request, response);
    if (!caller) return undefined;
    const body = await readJson(request, response);
    if (!body) return undefined;
    exactFields(body, [], ['proMemberId']);

    // Limit before screening so repeated attempts cannot keep triggering external checks.
    if (caller.kind === 'member') {
      const hit = allowClaimRequest(caller, caller.member);
      if (!hit.allowed) return claimRateLimited(response, hit);
    }
    const resolved = await resolveAcceptingPro(caller, body, response);
    if (!resolved) return undefined;
    if (caller.kind === 'reviewer') {
      const hit = allowClaimRequest(caller, resolved.pro);
      if (!hit.allowed) return claimRateLimited(response, hit);
    }

    const result = await claimOneNeed(needId, resolved.pro, resolved.actor, now());
    if (!result.ok) return err(response, result.status, result.code, result.extra);
    if (caller.kind === 'reviewer' && result.job) {
      const current = await portalStore.getNeed(needId);
      result.job = reviewerPreview(result.job, current);
    }
    return sendJson(response, 200, { network, job: result.job });
  }

  async function handleAcceptBatch(request, response) {
    const caller = await authenticateCallerFirst(request, response);
    if (!caller) return undefined;
    const body = await readJson(request, response);
    if (!body) return undefined;
    exactFields(body, ['needIds'], ['proMemberId']);
    if (!Array.isArray(body.needIds) || body.needIds.length < 1 || body.needIds.length > 50) {
      return err(response, 400, 'invalid_field', { field: 'needIds' });
    }
    const uniqueIds = [];
    const seen = new Set();
    for (const raw of body.needIds) {
      const id = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
      if (!UUID_RE.test(id)) return err(response, 400, 'invalid_field', { field: 'needIds' });
      if (!seen.has(id)) { seen.add(id); uniqueIds.push(id); }
    }
    if (caller.kind === 'member') {
      const hit = allowClaimRequest(caller, caller.member);
      if (!hit.allowed) return claimRateLimited(response, hit);
    }
    const resolved = await resolveAcceptingPro(caller, body, response);
    if (!resolved) return undefined;
    if (caller.kind === 'reviewer') {
      const hit = allowClaimRequest(caller, resolved.pro);
      if (!hit.allowed) return claimRateLimited(response, hit);
    }

    // Ask for the agreement before claiming any item in a mixed batch.
    if (portalStore) {
      for (const id of uniqueIds) {
        const [job, need] = await Promise.all([veriproStore.getJob(id), portalStore.getNeed(id)]);
        if (!need || need.status !== 'open') continue;
        if (job ? (job.acceptedProId || job.jobStatus !== 'open') : Boolean(need.vendorAddress)) continue;
        if (!matchesProfile(resolved.pro, job ? job.tradeCategory : needTrade(need))) continue;
        const charity = job ? null : await publicCharityForNeed(need);
        if (await needsConfidentiality(need, charity, job)) {
          let agreed;
          try { agreed = await confidentialityFor(resolved.pro.id); }
          catch { return err(response, 503, 'veripro_unavailable'); }
          if (!agreed) {
            return err(response, 409, 'confidentiality_required', {
              version: agreement.version,
              failed: uniqueIds.map((needId) => ({ needId, error: 'confidentiality_required' })),
            });
          }
        }
      }
    }

    const nowMs = now();
    const accepted = [];
    const failed = [];
    for (const id of uniqueIds) {
      const r = await claimOneNeed(id, resolved.pro, resolved.actor, nowMs);
      if (r.ok && caller.kind === 'reviewer') {
        const current = await portalStore.getNeed(id);
        r.job = reviewerPreview(r.job, current);
      }
      if (r.ok) accepted.push(r.job);
      else failed.push({ needId: id, error: r.code });
    }
    return sendJson(response, accepted.length > 0 ? 200 : 409, {
      network,
      accepted,
      failed,
    });
  }

  async function handleReleaseClaim(request, response, needId) {
    const ctx = await resolveMemberWalletSession(request, response);
    if (!ctx) return undefined;
    const hit = releaseRequests.hit(String(ctx.member.id), 20);
    if (!hit.allowed) return claimRateLimited(response, hit);
    const body = await readJson(request, response);
    if (!body) return undefined;
    exactFields(body, [], []);
    const job = await veriproStore.getJob(needId);
    if (job) return err(response, 409, 'claim_not_releasable');
    const released = await portalStore.releaseClaim(
      needId, { memberId: ctx.member.id },
      { account: ctx.session.address, method: 'wallet' }, now());
    if (!released) return err(response, 404, 'job_not_found');
    if (released.forbidden) return err(response, 403, 'wrong_wallet');
    if (released.conflict) return err(response, 409, released.conflict);
    return sendJson(response, 200, { network, needId, released: true });
  }

  async function handleGetJobEscrow(response, needId, request = null) {
    if (await jobReadLimited(request, response)) return undefined;
    const job = await veriproStore.getJob(needId);
    if (!job) return err(response, 404, 'job_not_found');
    const need = await portalStore.getNeed(needId);
    if (!need) return err(response, 404, 'job_not_found');
    const viewer = await viewingMember(request);
    if (!nativeDetailsVisible(job, viewer)) return err(response, 404, 'job_not_found');
    const nowMs = now();
    const summary = await escrowSummaryForJob(needId, nowMs, need);
    return sendJson(response, 200, {
      network,
      needId,
      jobStatus: job.jobStatus,
      escrowEligible: Boolean(job.acceptedProId),
      acceptedProId: job.acceptedProId,
      amountUsd: job.amountUsd,
      destinationTag: need.destinationTag ?? null,
      cancelAfterDays: need.cancelAfterDays,
      shippingTier: summary.shipping ? summary.shipping.shippingTier : need.shippingTier,
      ...summary,
      platformFeePercent: 0,
      sharedRoutes: sharedRoutesFor(
        needId,
        summary.escrow ? summary.escrow.id : null,
        summary.escrow ? summary.escrow.condition : null,
      ),
    });
  }

  async function handleWithdrawJob(request, response, needId) {
    const caller = await authenticateCallerFirst(request, response);
    if (!caller) return undefined;
    const job = await veriproStore.getJob(needId);
    if (!job) return err(response, 404, 'job_not_found');
    const [need, poster] = await Promise.all([
      portalStore.getNeed(needId),
      veriproStore.getMember(job.posterMemberId),
    ]);
    if (!need || !poster) return err(response, 404, 'job_not_found');
    if (caller.kind === 'member' && (caller.member.id !== poster.id || caller.ctx.session.address !== poster.xrplAddress)) {
      return err(response, 403, 'wrong_wallet');
    }
    const auth = caller.kind === 'reviewer'
      ? { kind: 'reviewer', actor: { account: poster.xrplAddress, method: 'reviewer' }, principal: caller.principal, member: poster }
      : { kind: 'member', actor: { account: caller.ctx.session.address, method: caller.ctx.session.authMethod || 'wallet' }, ctx: caller.ctx, member: caller.member };
    const live = deliveryStore
      ? (await deliveryStore.listEscrowsForNeeds([needId])).some((e) => e.status === 'funded' || e.status === 'released')
      : false;
    if (live) return err(response, 409, 'job_already_funded');
    const nowMs = now();
    const withdrawn = await portalStore.withdrawNeed(needId, need.applicationId, auth.actor, nowMs);
    if (!withdrawn || withdrawn.conflict) {
      return err(response, 409, 'job_cannot_withdraw', withdrawn && withdrawn.status ? { status: withdrawn.status } : {});
    }
    const cancelledJob = await veriproStore.updateJobStatus(needId, 'cancelled', nowMs);
    const pro = job.acceptedProId ? await veriproStore.getMember(job.acceptedProId) : null;
    const view = await jobView(cancelledJob || job, withdrawn, poster, pro, nowMs);
    if (caller.kind === 'member') {
      let current = null;
      try { current = await veriproStore.getMember(caller.member.id); } catch { /* Return only the preview. */ }
      if (!canViewDetails(current)) {
        const preview = previewJob(view, withdrawn);
        delete preview.postalCode;
        return sendJson(response, 200, { network, job: preview });
      }
    }
    return sendJson(response, 200, { network, job: view });
  }

  function sendKnownError(response, error) {
    if (error instanceof VeriProError) {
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

  /**
   * GET /v1/veripro/earnings: the signed-in verified member's own paid jobs (released escrows paid to
   * the member's wallet). Member wallet session only; never another member's records.
   */
  async function handleEarnings(request, response, url) {
    const ctx = await resolveMemberWalletSession(request, response);
    if (!ctx) return undefined;
    if (!donorStore || typeof donorStore.listReleasedEarnings !== 'function') {
      return err(response, 503, 'veripro_earnings_unavailable');
    }
    try {
      const nowMs = now();
      const forceCsv = url.pathname === '/v1/veripro/earnings.csv';
      // Same query rules and cursor format as GET /v1/vendor/earnings (one UTC tax year).
      const q = earningsQuery.parseEarningsQuery(url.searchParams, { nowMs, scope: 'veripro', forceCsv });
      const report = await records.veriproEarnings({
        donorStore, veriproStore, member: ctx.member, query: q, network, nowMs,
        sources: { deliveryStore, portalStore, veriproStore },
      });
      if (q.format === 'csv') {
        return records.sendCsv(response, records.veriproEarningsCsv(report), 'veripro-earnings-' + q.year + '.csv');
      }
      return sendJson(response, 200, report);
    } catch (error) {
      if (error instanceof records.EarningsError) return err(response, error.status, error.code, error.field ? { field: error.field } : {});
      throw error;
    }
  }

  async function handleVeriPro(request, response, url) {
    const path = url.pathname;
    let m;
    try {
      // Pre-hooks on shared zero-custody XRPL routes for VeriPro jobs.
      if (request.method === 'POST') {
        if ((m = ROUTES.sharedGiftStart.exec(path))) {
          return await guardSharedProJob(response, m[1].toLowerCase(), { requireAccepted: true });
        }
        if ((m = ROUTES.sharedReleaseKeys.exec(path))) {
          return await guardSharedProJob(response, m[1].toLowerCase());
        }
        if ((m = ROUTES.sharedCharityHalf.exec(path))) {
          const kit = donorStore ? await donorStore.getReleaseKit(m[1].toUpperCase()) : null;
          if (kit && kit.needId) return await guardSharedProJob(response, kit.needId);
        }
        if ((m = ROUTES.sharedProofStart.exec(path))) {
          const esc = deliveryStore ? await deliveryStore.getEscrow(m[1].toLowerCase()) : null;
          if (esc && esc.needId) return await guardSharedProJob(response, esc.needId);
        }
        if ((m = ROUTES.sharedDecision.exec(path))) {
          const proof = deliveryStore ? await deliveryStore.getProof(m[1].toLowerCase()) : null;
          if (proof && proof.needId) return await guardSharedProJob(response, proof.needId);
        }
        if ((m = ROUTES.sharedRollover.exec(path))) {
          const req = donorStore && typeof donorStore.getGiftRequest === 'function'
            ? await donorStore.getGiftRequest(m[1].toLowerCase()) : null;
          if (req && req.needId) return await guardSharedProJob(response, req.needId);
        }
      }

      if (!path.startsWith('/v1/veripro')) return false;

      // Strictly fail-closed gate on every /v1/veripro/* route (VERIPRO_TESTNET=enabled).
      if (!requireGate(response)) return true;

      if (path === '/v1/veripro/auth/xaman/start') {
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        return await handleXamanStart(request, response), true;
      }
      if ((m = /^\/v1\/veripro\/auth\/xaman\/([^/]+)$/.exec(path))) {
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        return await handleXamanPoll(request, response, m[1]), true;
      }
      if (path === '/v1/veripro/auth/logout') {
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        return await handleLogout(request, response), true;
      }
      if (path === '/v1/veripro/confidentiality') {
        if (request.method !== 'GET' && request.method !== 'POST') return methodNotAllowed(response, 'GET, POST'), true;
        return await handleConfidentiality(request, response), true;
      }
      if (path === '/v1/veripro/payout-range') {
        if (request.method !== 'GET' && request.method !== 'POST') return methodNotAllowed(response, 'GET, POST'), true;
        return await handlePayoutRange(request, response), true;
      }
      if (path === '/v1/veripro/status') {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handleStatus(response), true;
      }
      if (path === '/v1/veripro/members') {
        if (request.method === 'POST') return await handleRegisterMember(request, response), true;
        if (request.method === 'GET') return await handleListMembers(request, response, url), true;
        return methodNotAllowed(response, 'GET, POST'), true;
      }
      if ((m = ROUTES.memberVerifyEmail.exec(path))) {
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        return await handleVerifyEmail(request, response, m[1].toLowerCase()), true;
      }
      if ((m = ROUTES.memberVerify.exec(path))) {
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        return await handleVerifyMember(request, response, m[1].toLowerCase()), true;
      }
      if ((m = ROUTES.member.exec(path))) {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handleGetMember(request, response, m[1].toLowerCase()), true;
      }
      if (path === '/v1/veripro/earnings' || path === '/v1/veripro/earnings.csv') {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handleEarnings(request, response, url), true;
      }
      if (path === '/v1/veripro/jobs') {
        if (request.method === 'POST') return await handleCreateJob(request, response), true;
        if (request.method === 'GET') return await handleListJobs(response, url, request), true;
        return methodNotAllowed(response, 'GET, POST'), true;
      }
      if (path === '/v1/veripro/jobs/accept-batch') {
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        return await handleAcceptBatch(request, response), true;
      }
      if ((m = ROUTES.jobAccept.exec(path))) {
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        return await handleAcceptJob(request, response, m[1].toLowerCase()), true;
      }
      if ((m = ROUTES.jobEscrow.exec(path))) {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handleGetJobEscrow(response, m[1].toLowerCase(), request), true;
      }
      if ((m = ROUTES.jobReleaseClaim.exec(path))) {
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        return await handleReleaseClaim(request, response, m[1].toLowerCase()), true;
      }
      if ((m = ROUTES.jobWithdraw.exec(path))) {
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        return await handleWithdrawJob(request, response, m[1].toLowerCase()), true;
      }
      if ((m = ROUTES.job.exec(path))) {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handleGetJob(response, m[1].toLowerCase(), request), true;
      }

      return err(response, 404, 'not_found'), true;
    } catch (error) {
      if (error && error.name === 'JsonDepthError') throw error;
      if (!response.headersSent && sendKnownError(response, error)) return true;
      console.error('VeriPro request failed (' + (error && error.code ? error.code : 'error') + ').');
      if (!response.headersSent) err(response, 503, 'veripro_unavailable');
      return true;
    }
  }

  return handleVeriPro;
}

module.exports = {
  createVeriProRoutes,
  evaluateVeriProGate,
  MEMBER_ROLES,
  PRO_ACCEPT_ROLES,
  TRADE_CATEGORIES,
  SOURCE_WINGS,
  PUBLIC_RECORD_SOURCES,
};
