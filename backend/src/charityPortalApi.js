'use strict';

/**
 * Charity Portal HTTP routes (Testnet). Mounted by api.js before the closed product doors.
 *
 *   GET  /v1/charity/signin-options     which sign-in methods this deployment has turned on
 *   POST /v1/charity/session            wallet-ownership proof (manual signature) -> session
 *   POST /v1/charity/xaman/start        start a one-tap Xaman sign-in (QR / deep link)
 *   POST /v1/charity/xaman/finalize     verify the signed Xaman SignIn -> wallet session
 *   POST /v1/charity/email/start        email a one-time code (Turnstile; generic answer)
 *   POST /v1/charity/email/verify       code -> email session (view, drafts, withdraw only)
 *   GET  /v1/charity/session            profile and verification status
 *   POST /v1/charity/session/logout     revoke the session
 *   GET  /v1/charity/needs              the signed-in charity's needs (verified only)
 *   POST /v1/charity/needs              create a need, or a private draft with draft: true
 *   POST /v1/charity/needs/:id          edit a need (open needs need a wallet session)
 *   POST /v1/charity/needs/:id/publish  publish a draft (wallet session only)
 *   POST /v1/charity/needs/:id/withdraw withdraw an open need or discard a draft
 *   GET  /v1/public/needs[?charity=id]  open needs of verified, publicly listed charities
 *   GET  /v1/charity/portal-config      currencies, limits, and XRPL time constants
 *   POST /v1/charity/bio                public bio { bio } (wallet session; areaOnly drops the street)
 *
 * Two kinds of session. A wallet session (manual signature or Xaman) can do everything
 * below. An email session can view the dashboard, save and edit drafts, and withdraw;
 * anything that puts a need in public (create open, edit open, publish) answers
 * 403 wallet_signature_required.
 *
 * Nothing here signs, submits, or moves funds. Seeds, keys, preimages, and fulfillments
 * are refused. The 403 compliance_closed product doors in api.js are untouched.
 */

const { NETWORK } = require('./config');
const { isTestnetSandboxEin, TESTNET_SANDBOX_NOTE } = require('./testnetSandboxEin');
const { xamanReturnUrl } = require('./mobileReturn');
const { CharityBioError, normalizeBio, publicBioView, presentBio, isProtectedCharity, maskCharity, publicNeedView } = require('./charityBio');
const { charityArea, areaForZip, formatArea, claimedAreaFor } = require('./charityArea');
const { createHash, randomBytes, randomUUID } = require('node:crypto');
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
  setPortalSessionCookie,
  clearPortalSessionCookie,
  extractSessionToken,
  readSessionToken,
  sameHex,
  toClassicAddress,
  unlinkableMarker,
  validateNeedInput,
  resolveNeedShippingTier,
  walletLinkHash,
  walletLinkHashForApplication,
} = require('./charityPortal');
const { shippingTierCatalog } = require('./shippingTiers');

const { verifyOwnershipProof } = require('./walletProof');
const { assertNoSecretKeys } = require('./auditMemo');
const { decryptPrivateData, encryptPrivateData, getApplicationDataKey, getPreviousApplicationDataKey } = require('./applicationData');
const { normalizeEin } = require('./irsRegistry');
const { createSlidingWindow } = require('./securityHeaders');
const xaman = require('./xamanSignIn');
const { setXamanResumeCookie, verifyXamanResumeCookie, clearXamanResumeCookie, clearGoneXamanResumeCookie } = require('./xamanResumeCookie');
const emailLogin = require('./emailLogin');
const { createCharityAccountBridge, selectAccountToken, sendBridgeError } = require('./charityAccountBridge');

const UUID_RE = '[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';
const NEED_ROUTE = new RegExp(`^/v1/charity/needs/(${UUID_RE})(/withdraw|/publish|/release-claim)?$`, 'i');
const HEX64 = /^[0-9a-f]{64}$/;
const MAX_DRAFTS = 50;
// Xaman allows roughly 30 payload creations a minute per app; stay well under it.
const XAMAN_STARTS_PER_MINUTE = 20;
const sha256 = (value) => createHash('sha256').update(value).digest('hex');
const UUID_ONLY = new RegExp(`^${UUID_RE}$`, 'i');

const LABELS = Object.freeze({
  network: 'XRPL Testnet only. Mainnet is disabled.',
  verification: 'VeriChar verification is a reviewer attestation about dated public records. It is not an IRS determination, a tax receipt, or a legal sanctions clearance.',
  custody: 'VeriChar never holds funds or keys. Each gift is the donor\'s own conditional escrow payable only to the named vendor.',
  needs: 'A listed need is a request, not a donation. Gifts are made by donors from their own wallets.',
  wallet: 'Your wallet is your sign-in key. It never receives donations, and it can have a zero balance: signing in only needs the key pair, not XRP.',
  emailSession: 'Signed in with email: you can view your dashboard, save drafts, and withdraw a listing. Publishing a need needs a wallet sign-in.',
});

function portalConfig() {
  return {
    network: NETWORK,
    currencies: portalCurrencies(),
    limits: {
      maxQuantity: MAX_QUANTITY,
      maxTotalDrops: MAX_XRP_DROPS.toString(),
      maxXrpDecimals: 6,
      cancelAfterDays: { min: 1, max: MAX_CANCEL_AFTER_DAYS },
      maxListingDays: MAX_LISTING_DAYS,
      maxOpenNeeds: MAX_OPEN_NEEDS,
      maxDrafts: MAX_DRAFTS,
      sessionTtlSeconds: SESSION_TTL_SECONDS,
    },
    xrpl: {
      dropsPerXrp: 1000000,
      rippleEpochUnix: RIPPLE_EPOCH_UNIX,
      escrowTimeFields: 'CancelAfter and FinishAfter are seconds since the Ripple Epoch (2000-01-01T00:00:00Z).',
    },
    proofDomains: [...PORTAL_PROOF_DOMAINS],
    shippingTiers: shippingTierCatalog(),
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
 * @param {null|{ createSignIn: Function, getPayload: Function, cancelPayload?: Function }} [deps.xamanClient]
 *   Xaman platform client (xamanSignIn.js); null turns one-tap sign-in off.
 * @param {null|{ name: string, send: Function }} [deps.emailSender] emailLogin.js sender; null = off
 * @param {(token: string) => Promise<boolean>} [deps.verifyEmailChallenge] Turnstile check
 * @param {string} [deps.portalUrl] where Xaman sends the phone back after signing
 */
function createCharityPortalRoutes({
  sendJson,
  readBody,
  applicationStore,
  portalStore,
  walletProofNonces,
  applicationDataKey,
  previousApplicationDataKey,
  now,
  controlledAddresses = new Set(),
  resolveCharity = null,
  onWalletProof = null,
  xamanClient = null,
  emailSender = null,
  verifyEmailChallenge = async () => false,
  portalUrl = 'https://verichar.net/charity',
  loadAccountSession = null,
  loadAccountSessionFromRequest = null,
  isAccountSessionFamilyLive = null,
  revokeAccountSession = null,
  revokeAccountSessionFamily = null,
  production = process.env.NODE_ENV === 'production' || Boolean(process.env.RENDER),
  corsOrigins = null,
}) {
  const accountBridge = createCharityAccountBridge({
    loadAccountSession,
    applicationStore,
    resolveCharity,
    keys: () => keys(),
    openPrivate: (record, key) => openPrivate(record, key),
    controlledAddresses,
    now,
  });
  const xamanStarts = createSlidingWindow({ windowMs: 60_000, now, maxKeys: 1 });

  /**
   * Current keys (every write) plus, during an APPLICATION_DATA_KEY rotation, the READ-ONLY previous
   * key's blind-index keys (APPLICATION_DATA_KEY_PREVIOUS): rows indexed before the rotation are
   * still found, and their private data still opens. A malformed previous key throws (fail closed).
   */
  function keys() {
    const dataKey = getApplicationDataKey(applicationDataKey);
    const previousDataKey = getPreviousApplicationDataKey(previousApplicationDataKey, dataKey);
    return {
      dataKey,
      linkKey: deriveWalletLinkKey(dataKey),
      emailKey: emailLogin.deriveEmailKey(dataKey),
      previous: previousDataKey
        ? { dataKey: previousDataKey, linkKey: deriveWalletLinkKey(previousDataKey), emailKey: emailLogin.deriveEmailKey(previousDataKey) }
        : null,
    };
  }

  /** Decrypt a row's private data: current key first, then the previous key during a rotation. */
  function openPrivate(record, key) {
    return decryptPrivateData(record, key, previousApplicationDataKey);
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
    const authMethod = session.authMethod === 'email' ? 'email' : session.authMethod === 'account' ? 'account' : 'wallet';
    const canListNeeds = status === 'verified' && !application.flagged_at;
    return {
      id: application.id,
      status,
      statusNote: CHARITY_STATUS_COPY[status] || '',
      organizationName: privateData.organizationName || '',
      einMasked: maskEin(privateData.taxId),
      xrplAccount: session.address,
      website: privateData.website || '',
      publicSummary: privateData.publicSummary || '',
      postalCode: (presentBio(application.public_bio || application.bio || null) || { postalCode: '' }).postalCode || '',
      publicListingRequested: application.public_listing === true,
      publicDirectory: status === 'verified' && application.public_listing === true && !application.flagged_at,
      canListNeeds,
      canPublish: canListNeeds && (authMethod === 'wallet' || authMethod === 'account'),
      authMethod,
      ...(authMethod === 'account' ? { ein: normalizeEin(privateData.taxId) } : {}),
      underReview: Boolean(application.flagged_at),
      submittedAt: application.created_at ? new Date(application.created_at).toISOString() : null,
      updatedAt: application.updated_at ? new Date(application.updated_at).toISOString() : null,
      // Public bio (charityBio.js): shown on /donate?charity=<id> once the charity is listed.
      bio: application.public_bio || null,
      bioPagePath: '/donate?charity=' + application.id,
      network: NETWORK,
    };
  }

  /** Find charity applications linked to (ein, address), backfilling older rows. */
  async function findLinkedApplications(linkKey, dataKey, ein, address, previousLinkKey = null) {
    const target = walletLinkHash(linkKey, ein, address);
    if (!target) return [];
    const found = await applicationStore.findCharitiesByWalletLink(target);
    if (found.length > 0) return found;
    if (previousLinkKey) {
      // Rotation: rows linked under the previous key are still found (never re-keyed in place).
      const previousTarget = walletLinkHash(previousLinkKey, ein, address);
      const foundPrevious = previousTarget ? await applicationStore.findCharitiesByWalletLink(previousTarget) : [];
      if (foundPrevious.length > 0) return foundPrevious;
    }
    // Rows created before wallet links existed: decrypt once, store the link, match.
    const legacy = await applicationStore.listCharitiesWithoutWalletLink(500);
    const matches = [];
    for (const row of legacy) {
      let privateData;
      try {
        privateData = openPrivate(row, dataKey);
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

  /** Find charity applications whose contact email matches, backfilling older rows. */
  async function findApplicationsByEmail(emailKey, dataKey, email, previousEmailKey = null) {
    const target = emailLogin.emailHash(emailKey, email);
    if (!target) return [];
    const found = await applicationStore.findCharitiesByEmailHash(target);
    if (found.length > 0) return found;
    if (previousEmailKey) {
      const previousTarget = emailLogin.emailHash(previousEmailKey, email);
      const foundPrevious = previousTarget ? await applicationStore.findCharitiesByEmailHash(previousTarget) : [];
      if (foundPrevious.length > 0) return foundPrevious;
    }
    const legacy = await applicationStore.listCharitiesWithoutEmailHash(500);
    const matches = [];
    for (const row of legacy) {
      let privateData;
      try {
        privateData = openPrivate(row, dataKey);
      } catch {
        continue;
      }
      const hash = emailLogin.emailHash(emailKey, privateData.contactEmail) || unlinkableMarker(emailKey, row.id);
      await applicationStore.setContactEmailHash(row.id, hash);
      if (sameHex(hash, target)) matches.push(row);
    }
    return matches;
  }

  async function loadApplication(id) {
    const application = resolveCharity ? await resolveCharity(id) : await applicationStore.getForReview(id);
    return application && application.kind === 'charity' ? application : null;
  }

  /**
   * Shared tail of every sign-in: store a hashed session token and answer 201.
   * authMethod 'wallet' records wallet-proof evidence for the reviewer checklist.
   */
  async function establishSession(request, response, { application, privateData, address, authMethod, nowMs, accountId = null, accountSessionFamily = null, accountExpiresAt = null }) {
    const token = createSessionToken();
    const expiresMs = authMethod === 'account'
      ? Math.min(nowMs + SESSION_TTL_SECONDS * 1000, accountExpiresAt)
      : nowMs + SESSION_TTL_SECONDS * 1000;
    if (!Number.isFinite(expiresMs) || (authMethod === 'account' && expiresMs <= nowMs)) {
      return sendJson(response, 401, { error: 'session_expired_or_invalid' });
    }
    const expiresAt = new Date(expiresMs).toISOString();
    try {
      await portalStore.createSession({
        tokenHash: hashSessionToken(token), applicationId: application.id, address, expiresAt, authMethod,
        ...(authMethod === 'account' ? { accountId, accountSessionFamily } : {}),
      });
    } catch {
      console.error('Charity session could not be stored.');
      return sendJson(response, 503, { error: 'charity_portal_unavailable' });
    }
    // Close the race with an account logout or deletion that happened while this session was being created.
    if (authMethod === 'account') {
      let live = false;
      try { live = typeof isAccountSessionFamilyLive === 'function' && await isAccountSessionFamilyLive(accountId, accountSessionFamily); }
      catch { live = false; }
      if (!live) {
        try { await portalStore.revokeSession(hashSessionToken(token), now()); } catch { /* reads also reject it */ }
        return sendJson(response, 401, { error: 'session_expired_or_invalid' });
      }
    }
    if (authMethod === 'wallet' && onWalletProof) {
      // Evidence for the reviewer checklist: this account proved control for this EIN.
      try {
        await onWalletProof(application.id, address, nowMs);
      } catch {
        console.error('Wallet-proof evidence could not be recorded.');
      }
    }
    setPortalSessionCookie(request, response, token, {
      production,
      ...(authMethod === 'account' ? { maxAgeSeconds: Math.max(1, Math.floor((expiresMs - now()) / 1000)) } : {}),
    });
    return sendJson(response, 201, {
      session: { token, expiresAt, address, network: NETWORK, authMethod },
      charity: charityProfile(application, privateData, { address, authMethod }),
      labels: LABELS,
    });
  }

  /** The charity application linked to (ein, address) after a wallet proof, or null. */
  async function linkedApplicationFor(portalKeys, ein, address) {
    const linked = await findLinkedApplications(portalKeys.linkKey, portalKeys.dataKey, ein, address, portalKeys.previous && portalKeys.previous.linkKey);
    const application = chooseLinkedApplication(linked);
    if (!application) return null;
    const privateData = openPrivate(application, portalKeys.dataKey);
    // Fail closed: the proven wallet and EIN must belong to one charity application.
    if (toClassicAddress(privateData.xrplAccount) !== address || privateData.taxId !== ein) return null;
    return { application, privateData };
  }

  /** Resolve the bearer session; sends 401 and returns null when it is not valid. */
  async function requireSession(request, response) {
    const ext = extractSessionToken(request, { production, corsOrigins });
    if (ext.csrfFailed) { sendJson(response, 403, { error: 'csrf_check_failed' }); return null; }
    const token = ext.token;
    if (!token) {
      try {
        const accountToken = selectAccountToken(request);
        if (accountToken) return await accountBridge.resolve(accountToken, request);
      } catch (error) {
        sendBridgeError(sendJson, response, error);
        return null;
      }
      sendJson(response, 401, { error: 'unauthorized' });
      return null;
    }
    const nowMs = now();
    const session = await portalStore.getSession(hashSessionToken(token), nowMs);
    if (!session || (session.authMethod === 'account'
        && !(typeof isAccountSessionFamilyLive === 'function'
          && await isAccountSessionFamilyLive(session.accountId, session.accountSessionFamily)))) {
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
    const privateData = openPrivate(application, keys().dataKey);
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

    let linked;
    try {
      linked = await linkedApplicationFor(portalKeys, challenge.ein, challenge.address);
    } catch {
      console.error('Charity portal application lookup failed.');
      return sendJson(response, 503, { error: 'application_service_unavailable' });
    }
    if (!linked) return sendJson(response, 403, { error: 'wallet_not_linked' });
    return establishSession(request, response, { ...linked, address: challenge.address, authMethod: 'wallet', nowMs });
  }

  function signInOptions() {
    return {
      passkey: Boolean(loadAccountSessionFromRequest || loadAccountSession),
      xaman: Boolean(xamanClient),
      email: Boolean(emailSender),
      manual: true,
      walletNeedsXrp: false,
      labels: LABELS,
    };
  }

  async function handleAccountSessionBridge(request, response) {
    if (!loadAccountSessionFromRequest && !loadAccountSession) {
      return sendJson(response, 503, { error: 'charity_portal_unavailable' });
    }
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    let accountToken = null;
    if (loadAccountSessionFromRequest) {
      const found = await loadAccountSessionFromRequest(request);
      if (found && found.csrfFailed) return sendJson(response, 403, { error: 'csrf_check_failed' });
      accountToken = found && found.token ? found.token : null;
    } else {
      try { accountToken = selectAccountToken(request); } catch (error) { return sendBridgeError(sendJson, response, error); }
    }
    if (!accountToken) return sendJson(response, 401, { error: 'unauthorized' });
    let bridged;
    try {
      bridged = await accountBridge.resolve(accountToken, request);
    } catch (error) {
      return sendBridgeError(sendJson, response, error);
    }
    const source = await loadAccountSession(accountToken, request);
    if (!source || !source.session || !source.session.familyId) {
      return sendJson(response, 401, { error: 'session_expired_or_invalid' });
    }
    return establishSession(request, response, {
      application: bridged.application,
      privateData: bridged.privateData,
      address: bridged.session.address,
      authMethod: 'account',
      accountId: bridged.session.accountId,
      accountSessionFamily: source.session.familyId,
      accountExpiresAt: source.session.absoluteExpiresAt
        ? Math.min(Date.parse(source.session.expiresAt), Date.parse(source.session.absoluteExpiresAt))
        : Date.parse(source.session.expiresAt),
      nowMs: now(),
    });
  }

  async function handleXamanStart(request, response) {
    if (!xamanClient) return sendJson(response, 503, { error: 'xaman_unavailable' });
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    let ein;
    try {
      ein = normalizeEin(body.ein);
    } catch {
      ein = null;
    }
    if (!ein) return sendJson(response, 400, { error: 'invalid_ein' });
    let portalKeys;
    try {
      portalKeys = keys();
    } catch {
      console.error('Charity portal keys are unavailable.');
      return sendJson(response, 503, { error: 'charity_portal_unavailable' });
    }
    if (!xamanStarts.hit('xaman', XAMAN_STARTS_PER_MINUTE).allowed) {
      response.setHeader('retry-after', '60');
      return sendJson(response, 429, { error: 'xaman_busy' });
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
        returnUrl: xamanReturnUrl(body, 'portal', requestId, `${portalUrl}?xaman=${requestId}`),
      });
      const encryptedEin = encryptPrivateData({ ein }, portalKeys.dataKey);
      await portalStore.createXamanRequest({
        id: requestId,
        secretHash: sha256(requestSecret),
        payloadUuid: created.uuid,
        nonce,
        messageHash,
        issuedAt,
        expiresAt,
        ein: encryptedEin,
      });
    } catch (error) {
      if (created && xamanClient.cancelPayload) await xamanClient.cancelPayload(created.uuid);
      console.error(`Xaman sign-in could not start (${error && error.code ? error.code : 'error'}).`);
      return sendJson(response, 503, { error: 'xaman_unavailable' });
    }
    setXamanResumeCookie(request, response, 'charitySignIn', requestId, sha256(requestSecret), expiresAt);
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

  async function handleXamanFinalize(request, response) {
    if (!xamanClient) return sendJson(response, 503, { error: 'xaman_unavailable' });
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    const requestId = typeof body.requestId === 'string' ? body.requestId.toLowerCase() : '';
    const requestSecret = typeof body.requestSecret === 'string' ? body.requestSecret.toLowerCase() : '';
    const resumeByCookie = body.requestSecret === undefined;
    if (!UUID_ONLY.test(requestId) || !(HEX64.test(requestSecret) || resumeByCookie)) return sendJson(response, 400, { error: 'invalid_request' });
    let portalKeys;
    try {
      portalKeys = keys();
    } catch {
      console.error('Charity portal keys are unavailable.');
      return sendJson(response, 503, { error: 'charity_portal_unavailable' });
    }
    const record = await portalStore.getXamanRequest(requestId);
    const secretMatches = resumeByCookie
      ? Boolean(record) && verifyXamanResumeCookie(request, 'charitySignIn', requestId, record.secretHash)
      : Boolean(record) && sameHex(record.secretHash, sha256(requestSecret));
    if (!secretMatches) {
      if (resumeByCookie) clearGoneXamanResumeCookie(request, response, 'charitySignIn', requestId);
      return sendJson(response, 404, { error: 'xaman_request_not_found' });
    }
    const endResume = () => {
      if (resumeByCookie || verifyXamanResumeCookie(request, 'charitySignIn', requestId, record.secretHash)) {
        clearXamanResumeCookie(request, response, 'charitySignIn', requestId);
      }
    };
    if (record.consumedAt) {
      endResume();
      if (record.outcome === 'rejected') return sendJson(response, 401, { error: 'xaman_rejected' });
      if (record.outcome === 'expired') return sendJson(response, 410, { error: 'xaman_expired' });
      if (record.outcome === 'invalid') return sendJson(response, 401, { error: 'wallet_proof_failed' });
      if (record.outcome === 'not_linked') return sendJson(response, 403, { error: 'wallet_not_linked' });
      return sendJson(response, 409, { error: 'xaman_request_used', outcome: record.outcome });
    }
    const nowMs = now();
    if (Date.parse(record.expiresAt) <= nowMs) {
      await portalStore.finishXamanRequest(requestId, 'expired', nowMs);
      endResume();
      return sendJson(response, 410, { error: 'xaman_expired' });
    }
    const message = xaman.signInMessage({
      domain: PORTAL_PROOF_DOMAINS[0], nonce: record.nonce, issuedAt: record.issuedAt, expiresAt: record.expiresAt,
    });
    if (!sameHex(xaman.signInMessageHash(message), record.messageHash)) {
      return sendJson(response, 503, { error: 'charity_portal_unavailable' });
    }
    let payload;
    try {
      payload = await xamanClient.getPayload(String(record.payloadUuid).toLowerCase());
    } catch (error) {
      console.error(`Xaman payload fetch failed (${error && error.code ? error.code : 'error'}).`);
      return sendJson(response, 503, { error: 'xaman_unavailable' });
    }
    const result = xaman.verifySignedSignIn(payload, { payloadUuid: String(record.payloadUuid).toLowerCase(), message });
    if (result.state === 'pending') return sendJson(response, 202, { status: 'pending', payloadResolved: result.payloadResolved === true, expiresAt: record.expiresAt });
    if (result.state === 'expired') {
      await portalStore.finishXamanRequest(requestId, 'expired', nowMs);
      endResume();
      return sendJson(response, 410, { error: 'xaman_expired' });
    }
    if (result.state === 'rejected') {
      await portalStore.finishXamanRequest(requestId, 'rejected', nowMs);
      endResume();
      return sendJson(response, 401, { error: 'xaman_rejected' });
    }
    if (result.state !== 'signed') {
      await portalStore.finishXamanRequest(requestId, 'invalid', nowMs);
      endResume();
      return sendJson(response, 401, { error: 'wallet_proof_failed', reason: result.reason });
    }

    let ein;
    let linked;
    try {
      ein = openPrivate(
        { private_data: record.ein.data, private_nonce: record.ein.nonce, private_auth_tag: record.ein.authTag },
        portalKeys.dataKey
      ).ein;
      linked = await linkedApplicationFor(portalKeys, ein, result.address);
    } catch {
      console.error('Charity portal application lookup failed.');
      return sendJson(response, 503, { error: 'application_service_unavailable' });
    }
    if (!linked) {
      await portalStore.finishXamanRequest(requestId, 'not_linked', nowMs);
      endResume();
      return sendJson(response, 403, { error: 'wallet_not_linked' });
    }
    // Single use: the request row and the nonce are each consumed exactly once.
    if (!(await portalStore.finishXamanRequest(requestId, 'signed', nowMs))) {
      endResume();
      return sendJson(response, 409, { error: 'xaman_request_used' });
    }
    let consumed;
    try {
      consumed = await walletProofNonces.consume({ nonce: record.nonce, challengeHash: record.messageHash, nowMs });
    } catch {
      endResume();
      console.error('Wallet-proof nonce check failed.');
      return sendJson(response, 503, { error: 'wallet_proof_unavailable' });
    }
    if (!consumed.ok) { endResume(); return sendJson(response, 401, { error: 'wallet_proof_failed', reason: consumed.reason }); }
    clearXamanResumeCookie(request, response, 'charitySignIn', requestId);
    return establishSession(request, response, { ...linked, address: result.address, authMethod: 'wallet', nowMs });
  }

  const EMAIL_START_ANSWER = Object.freeze({
    status: 'sent_if_registered',
    expiresInSeconds: emailLogin.CODE_TTL_SECONDS,
    note: 'If this email belongs to a charity on VeriChar, a 6-digit code is on its way.',
  });

  async function handleEmailStart(request, response) {
    if (!emailSender) return sendJson(response, 503, { error: 'email_signin_unavailable' });
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    const email = emailLogin.normalizeEmail(body.email);
    if (!email) return sendJson(response, 400, { error: 'invalid_email' });
    let human;
    try {
      human = await verifyEmailChallenge(body.challengeToken);
    } catch {
      console.error('Email sign-in security check is unavailable.');
      return sendJson(response, 503, { error: 'security_check_unavailable' });
    }
    if (!human) return sendJson(response, 403, { error: 'security_check_failed' });
    let portalKeys;
    try {
      portalKeys = keys();
    } catch {
      console.error('Charity portal keys are unavailable.');
      return sendJson(response, 503, { error: 'charity_portal_unavailable' });
    }
    const nowMs = now();
    const hash = emailLogin.emailHash(portalKeys.emailKey, email);
    const recent = await portalStore.countEmailCodes(hash, nowMs - emailLogin.CODE_WINDOW_SECONDS * 1000);
    // Same answer whether or not the email is registered or the per-email limit is hit.
    if (recent >= emailLogin.MAX_CODES_PER_WINDOW) return sendJson(response, 202, EMAIL_START_ANSWER);
    const application = chooseLinkedApplication(await findApplicationsByEmail(portalKeys.emailKey, portalKeys.dataKey, email, portalKeys.previous && portalKeys.previous.emailKey));
    if (!application) return sendJson(response, 202, EMAIL_START_ANSWER);
    let organizationName = '';
    try {
      organizationName = openPrivate(application, portalKeys.dataKey).organizationName || '';
    } catch {
      organizationName = '';
    }
    const id = randomUUID();
    const code = emailLogin.generateCode();
    await portalStore.createEmailCode({
      id,
      emailHash: hash,
      applicationId: application.id,
      codeHash: emailLogin.codeHash(portalKeys.emailKey, id, code),
      createdAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + emailLogin.CODE_TTL_SECONDS * 1000).toISOString(),
    });
    // Not awaited, so response time does not reveal whether the email is registered.
    Promise.resolve()
      .then(() => emailSender.send({ to: email, ...emailLogin.signInEmail({ code, organizationName }) }))
      .catch(() => console.error('Sign-in email could not be sent.'));
    return sendJson(response, 202, EMAIL_START_ANSWER);
  }

  async function handleEmailVerify(request, response) {
    if (!emailSender) return sendJson(response, 503, { error: 'email_signin_unavailable' });
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    const email = emailLogin.normalizeEmail(body.email);
    const code = typeof body.code === 'string' ? body.code.replace(/\s+/g, '') : '';
    if (!email) return sendJson(response, 400, { error: 'invalid_email' });
    if (!/^\d{6}$/.test(code)) return sendJson(response, 400, { error: 'invalid_code' });
    let portalKeys;
    try {
      portalKeys = keys();
    } catch {
      console.error('Charity portal keys are unavailable.');
      return sendJson(response, 503, { error: 'charity_portal_unavailable' });
    }
    const nowMs = now();
    const hash = emailLogin.emailHash(portalKeys.emailKey, email);
    const attempt = await portalStore.attemptEmailCode(hash, nowMs, emailLogin.MAX_ATTEMPTS);
    if (!attempt || !emailLogin.codeMatches(portalKeys.emailKey, attempt.id, code, attempt.codeHash)) {
      return sendJson(response, 401, { error: 'email_code_invalid' });
    }
    if (!(await portalStore.consumeEmailCode(attempt.id, nowMs))) return sendJson(response, 401, { error: 'email_code_invalid' });
    const application = attempt.applicationId ? await loadApplication(attempt.applicationId) : null;
    let privateData = null;
    try {
      if (application) privateData = openPrivate(application, portalKeys.dataKey);
    } catch {
      privateData = null;
    }
    const address = privateData ? toClassicAddress(privateData.xrplAccount) : null;
    // The contact email must still be the application's, and it must name its wallet.
    if (!application || !privateData || !address
      || !sameHex(emailLogin.emailHash(portalKeys.emailKey, privateData.contactEmail) || '', hash)) {
      return sendJson(response, 401, { error: 'email_code_invalid' });
    }
    return establishSession(request, response, { application, privateData, address, authMethod: 'email', nowMs });
  }

  async function handleSessionRead(request, response) {
    const ctx = await requireSession(request, response);
    if (!ctx) return undefined;
    let registryCheck = null;
    if (typeof applicationStore.getIrsEoBmfRecordByEin === 'function') {
      try {
        if (isTestnetSandboxEin(ctx.privateData.taxId, NETWORK)) {
          registryCheck = {
            source: 'VeriChar Testnet sandbox',
            status: 'testnet_sandbox',
            checkedAt: null,
            record: null,
            sandbox: true,
            label: TESTNET_SANDBOX_NOTE + '. Not an IRS record or determination.',
          };
        } else {
          const record = await applicationStore.getIrsEoBmfRecordByEin(ctx.privateData.taxId);
          registryCheck = { ...record, label: 'Public IRS EO BMF data snapshot. Not an IRS determination letter.' };
        }
      } catch {
        registryCheck = null;
      }
    }
    return sendJson(response, 200, {
      session: {
        expiresAt: ctx.session.expiresAt,
        address: ctx.session.address,
        network: NETWORK,
        authMethod: ctx.session.authMethod === 'email' ? 'email' : ctx.session.authMethod === 'account' ? 'account' : 'wallet',
      },
      charity: charityProfile(ctx.application, ctx.privateData, ctx.session),
      registryCheck,
      labels: LABELS,
    });
  }

  const isWalletSession = (ctx) => ctx.session.authMethod !== 'email';
  const listingActor = (ctx) => ({
    account: ctx.session.address,
    method: ctx.session.authMethod === 'account' ? 'account' : isWalletSession(ctx) ? 'wallet' : 'email',
  });
  const walletRequired = (response) => sendJson(response, 403, {
    error: 'wallet_signature_required',
    message: 'Publishing or changing a public need needs a wallet sign-in. Sign in with your wallet to continue.',
  });

  async function handleNeedWrite(request, response, ctx, needId, action) {
    const actor = listingActor(ctx);
    if (action === 'release-claim') {
      if (!isWalletSession(ctx)) return walletRequired(response);
      const result = await portalStore.releaseClaim(needId, { applicationId: ctx.application.id }, actor, ctx.nowMs);
      if (!result || result.forbidden) return sendJson(response, 404, { error: 'need_not_found' });
      if (result.conflict) return sendJson(response, 409, { error: result.conflict });
      return sendJson(response, 200, { need: presentNeed(result, { nowMs: ctx.nowMs }) });
    }
    if (action === 'withdraw') {
      const result = await portalStore.withdrawNeed(needId, ctx.application.id, actor, ctx.nowMs);
      if (!result) return sendJson(response, 404, { error: 'need_not_found' });
      if (result.conflict) return sendJson(response, 409, { error: 'need_not_open', status: result.status });
      return sendJson(response, 200, { need: presentNeed(result, { nowMs: ctx.nowMs }) });
    }
    if (action === 'publish') {
      if (!isWalletSession(ctx)) return walletRequired(response);
      const result = await portalStore.publishNeed(needId, ctx.application.id, actor, { maxOpen: MAX_OPEN_NEEDS, nowMs: ctx.nowMs });
      if (!result) return sendJson(response, 404, { error: 'need_not_found' });
      if (result.limit) return sendJson(response, 409, { error: 'open_need_limit', limit: MAX_OPEN_NEEDS });
      if (result.conflict) return sendJson(response, 409, { error: 'need_not_draft', status: result.status });
      return sendJson(response, 200, { need: presentNeed(result, { nowMs: ctx.nowMs }) });
    }
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    const { draft = false, ...needBody } = body;
    if (typeof draft !== 'boolean') return sendJson(response, 400, { error: 'invalid_field', field: 'draft' });
    let fields;
    try {
      fields = validateNeedInput(needBody, { nowMs: ctx.nowMs, charityAddress: ctx.session.address, controlledAddresses });
    } catch (error) {
      if (error instanceof CharityPortalError) return sendPortalError(response, error);
      throw error;
    }
    if (!needId) {
      const bio = presentBio(ctx.application.public_bio || ctx.application.bio || null);
      if (fields.tradeCategory === undefined) fields.tradeCategory = 'general_contracting';
      if (fields.postalCode === undefined) fields.postalCode = bio && !bio.areaOnly && bio.postalCode ? bio.postalCode : null;
    }
    if (needId) {
      // Email sessions may edit drafts only; a public need changes only with a wallet session.
      const statuses = isWalletSession(ctx) ? ['open', 'draft'] : ['draft'];
      // Shipping tier: omitted keeps the need's current snapshot; a sent tier is re-resolved.
      const existing = await portalStore.getNeed(needId);
      if (existing && existing.applicationId !== ctx.application.id) return sendJson(response, 404, { error: 'need_not_found' });
      // The store keeps the current payee when an edit names none, and rejects any change to it.
      Object.assign(fields, resolveNeedShippingTier(fields, existing || null));
      const result = await portalStore.updateNeed(needId, ctx.application.id, fields, actor, ctx.nowMs, { statuses });
      if (!result) return sendJson(response, 404, { error: 'need_not_found' });
      if (result.conflict === 'need_already_claimed' || result.conflict === 'need_reserved'
          || result.conflict === 'need_claimed_fields_locked') {
        return sendJson(response, 409, { error: result.conflict });
      }
      if (result.conflict && result.status === 'open' && !isWalletSession(ctx)) return walletRequired(response);
      if (result.conflict) return sendJson(response, 409, { error: 'need_not_open', status: result.status });
      return sendJson(response, 200, { need: presentNeed(result, { nowMs: ctx.nowMs }) });
    }
    if (!draft && !isWalletSession(ctx)) return walletRequired(response);
    Object.assign(fields, resolveNeedShippingTier(fields));
    const created = await portalStore.createNeed(
      { ...fields, id: randomUUID(), applicationId: ctx.application.id },
      actor,
      { maxOpen: MAX_OPEN_NEEDS, maxDrafts: MAX_DRAFTS, draft, nowMs: ctx.nowMs }
    );
    if (created.limit && draft) return sendJson(response, 409, { error: 'draft_limit', limit: MAX_DRAFTS });
    if (created.limit) return sendJson(response, 409, { error: 'open_need_limit', limit: MAX_OPEN_NEEDS });
    return sendJson(response, 201, { need: presentNeed(created, { nowMs: ctx.nowMs }) });
  }

  /** Wrap a POST-only route with the shared error handling. */
  async function postRoute(request, response, handler, label) {
    if (request.method !== 'POST') return methodNotAllowed(response, 'POST');
    try {
      return await handler(request, response);
    } catch (error) {
      if (error && error.name === 'JsonDepthError') throw error;
      console.error(`${label} request failed.`);
      if (!response.headersSent) return sendJson(response, 503, { error: 'charity_portal_unavailable' });
      return undefined;
    }
  }

  /** @returns {Promise<boolean>} true when the route was handled here. */
  async function handleCharityPortal(request, response, url) {
    const path = url.pathname;

    if (path === '/v1/charity/portal-config') {
      if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
      sendJson(response, 200, portalConfig());
      return true;
    }

    if (path === '/v1/charity/signin-options') {
      if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
      sendJson(response, 200, signInOptions());
      return true;
    }
    if (path === '/v1/charity/xaman/start') return await postRoute(request, response, handleXamanStart, 'Xaman start'), true;
    if (path === '/v1/charity/xaman/finalize') return await postRoute(request, response, handleXamanFinalize, 'Xaman finalize'), true;
    if (path === '/v1/charity/email/start') return await postRoute(request, response, handleEmailStart, 'Email start'), true;
    if (path === '/v1/charity/email/verify') return await postRoute(request, response, handleEmailVerify, 'Email verify'), true;
    if (path === '/v1/charity/account/session') return await postRoute(request, response, handleAccountSessionBridge, 'Account session bridge'), true;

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
          network: NETWORK,
          needs: rows.map((row) => {
            const { bio, ...charity } = row.charity;
            return { ...publicNeedView(presentNeed(row, { nowMs }), isProtectedCharity(bio), bio, row), charity: maskCharity(charity, bio) };
          }),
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
      const ext = extractSessionToken(request, { production, corsOrigins });
      if (ext.csrfFailed) { sendJson(response, 403, { error: 'csrf_check_failed' }); return true; }
      const token = ext.token;
      if (!token) {
        try {
          const accountToken = selectAccountToken(request);
          if (accountToken && typeof revokeAccountSession === 'function') {
            await accountBridge.accountFor(accountToken, request);
            if (await revokeAccountSession(accountToken, request)) {
              sendJson(response, 200, { signedOut: true });
              return true;
            }
            sendJson(response, 401, { error: 'session_expired_or_invalid' });
            return true;
          }
        } catch (error) {
          sendBridgeError(sendJson, response, error);
          return true;
        }
        sendJson(response, 401, { error: 'unauthorized' });
        return true;
      }
      try {
        const tokenHash = hashSessionToken(token);
        const current = await portalStore.getSession(tokenHash, now(), { forLogout: true });
        if (current && current.authMethod === 'account' && current.accountId && current.accountSessionFamily) {
          // End the account first so a failed request can be retried with this portal token.
          if (typeof revokeAccountSessionFamily !== 'function') throw new Error('account session revocation unavailable');
          await revokeAccountSessionFamily(current.accountId, current.accountSessionFamily);
        }
        await portalStore.revokeSession(tokenHash, now());
        clearPortalSessionCookie(request, response, { production });
        sendJson(response, 200, { signedOut: true });
      } catch {
        console.error('Charity session revoke failed.');
        sendJson(response, 503, { error: 'charity_portal_unavailable' });
      }
      return true;
    }

    // Public bio for the charity's page (/donate?charity=<id>): about text, website, and the
    // location. With areaOnly (for example a domestic violence shelter) the street address and
    // postal code are dropped before saving, so they are never stored or shown. Putting text
    // in public needs the wallet sign-in, like publishing a need.
    if (path === '/v1/charity/bio') {
      if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
      try {
        const ctx = await requireSession(request, response);
        if (!ctx) return true;
        if (ctx.session.authMethod === 'email') {
          sendJson(response, 403, { error: 'wallet_signature_required' });
          return true;
        }
        if (typeof applicationStore.setPublicBio !== 'function') {
          sendJson(response, 503, { error: 'charity_portal_unavailable' });
          return true;
        }
        const body = await readObjectBody(request, response);
        if (!body) return true;
        let bio;
        try {
          bio = normalizeBio(body.bio, { nowMs: ctx.nowMs });
        } catch (error) {
          if (!(error instanceof CharityBioError)) throw error;
          sendJson(response, 400, { error: error.code });
          return true;
        }
        if (bio.areaOnly) {
          let previous = ctx.application.public_bio || ctx.application.bio || null;
          if (typeof previous === 'string') {
            try { previous = JSON.parse(previous); } catch { previous = null; }
          }
          const supplied = typeof body.bio.postalCode === 'string' ? body.bio.postalCode.trim() : '';
          const samePlace = previous && previous.city === bio.city && previous.region === bio.region;
          const previousArea = samePlace && ((previous.areaOnly && charityArea(previous))
            || (typeof previous.postalCode === 'string' && previous.postalCode ? charityArea(previous) : null));
          const area = supplied && (!bio.country || bio.country === 'US')
            ? areaForZip(supplied, bio.region)
            : previousArea || charityArea(bio);
          if (area) bio.coarseArea = area;
        }
        const previousClaimedArea = claimedAreaFor(ctx.application);
        if (previousClaimedArea && portalStore && typeof portalStore.freezeUnsavedClaimAreas === 'function') {
          await portalStore.freezeUnsavedClaimAreas(ctx.application.id, previousClaimedArea);
        }
        await applicationStore.setPublicBio(ctx.application.id, bio);
        const view = publicBioView({ id: ctx.application.id, name: ctx.privateData.organizationName, summary: ctx.privateData.publicSummary, bio });
        if (isProtectedCharity(bio)) {
          const area = formatArea(charityArea(bio)) || '';
          if (view.location) view.location = { areaOnly: true, place: area, area, country: view.location.country };
          view.mapsUrl = null;
        }
        sendJson(response, 200, { network: NETWORK, bio, preview: view, listed: ctx.application.status === 'verified' && ctx.application.public_listing === true && !ctx.application.flagged_at });
      } catch (error) {
        if (error && error.name === 'JsonDepthError') throw error;
        console.error('Charity bio request failed.');
        if (!response.headersSent) sendJson(response, 503, { error: 'charity_portal_unavailable' });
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
        const action = needRoute?.[2] ? needRoute[2].slice(1) : null;
        // Reading and withdrawing stay possible while re-screening has paused listing.
        const readOrWithdraw = (isCollection && request.method === 'GET') || action === 'withdraw' || action === 'release-claim';
        if (!requireVerified(ctx, response, { allowFlagged: readOrWithdraw })) return true;
        if (isCollection && request.method === 'GET') {
          const rows = await portalStore.listNeedsForCharity(ctx.application.id);
          sendJson(response, 200, {
            network: NETWORK,
            needs: rows.map((row) => ({ ...presentNeed(row, { nowMs: ctx.nowMs }), funded: row.hasFunding === true })),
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
          action
        );
      } catch (error) {
        if (error && error.name === 'JsonDepthError') throw error;
        console.error('Charity needs request failed.');
        if (!response.headersSent) sendJson(response, 503, { error: 'charity_portal_unavailable' });
      }
      return true;
    }

    return false;
  }
  // Shared with deliveryApi.js so delivery routes use the same session and status rules.
  handleCharityPortal.requireSession = requireSession;
  handleCharityPortal.requireVerified = requireVerified;
  return handleCharityPortal;
}

module.exports = { createCharityPortalRoutes, portalConfig, LABELS };
