'use strict';

const { createHash, randomUUID, timingSafeEqual } = require('node:crypto');
const http = require('node:http');
const xrpl = require('xrpl');
const { API_TOKENS, API_CORS_ORIGINS, NETWORK } = require('./config');
const { connectClient } = require('./client');
const { createApplicationStore } = require('./applicationStore');
const {
  decryptPrivateData,
  encryptPrivateData,
  getApplicationDataKey,
  validateApplication,
} = require('./applicationData');
const {
  ComplianceClosed,
  assertMayAcceptDonation,
  assertMayIssueTaxReceipt,
  assertMayMarkCharityVerified,
  assertMaySubmitLedgerTransaction,
} = require('./compliance');
const {
  createOwnershipChallenge,
  challengeMessage,
  challengeMessageHex,
  challengeHash,
  verifyOwnershipProof,
} = require('./walletProof');
const { createDefaultNonceStore } = require('./walletProofNonces');
const {
  checkEscrowFinishAllowed,
  isDepositAuthEnabled,
  readDestinationRequirements,
  verifyDomainAndCredentialGate,
} = require('./depositGating');
const { findExpiredEscrows, buildEscrowCancelTx } = require('./escrowAutoCancel');
const { readCredentialOnLedger } = require('./credentialLifecycle');
const { credentialsAllowed } = require('./credentialsPolicy');
const { CREDENTIAL_TYPE } = require('./organizationCredential');
const {
  CURRENT_STAGE,
  STAGES,
  buildMilestoneUpdate,
  listMilestones,
} = require('./waitlistUpdates');
const { assertNoSecretKeys } = require('./auditMemo');
const { evaluateMainnetReadiness } = require('./mainnetReadiness');
const { createXrplProbe, evaluateOperationalStatus } = require('./monitoring');
const { getVerificationStandards } = require('./verificationStandards');
const { getAnalyticsSchema } = require('./enterpriseAnalytics');
const {
  PortalError,
  getPortalConfig,
  matchCharities,
  validatePolicy,
} = require('./enterprisePortal');
const {
  DonationRailError,
  assertNoDonorSecrets,
  buildXamanEscrowPayload,
  getDonationRailsCatalog,
  parseControlledAddresses,
  XAMAN_PAYLOAD_ENDPOINT,
} = require('./donationRails');
const {
  evaluateVendorReleaseGate,
  fetchEscrowFacts,
  readVendorTrustConfig,
} = require('./vendorVerification');
const { deriveWalletLinkKey, walletLinkHashForApplication } = require('./charityPortal');
const { charityArea, formatArea } = require('./charityArea');
const { createCharityPortalRoutes } = require('./charityPortalApi');
const { publicBioView, presentBio, protectedApplication, isProtectedCharity, PROTECTED_CHARITY } = require('./charityBio');
const { createDeliveryRoutes } = require('./deliveryApi');
const { createDefaultDeliveryStore } = require('./deliveryStore');
const { createDonorRoutes } = require('./donorApi');
const { createCheckoutQuoteService } = require('./checkoutQuote');
const { createVendorPortalRoutes } = require('./vendorPortalApi');
const { createDefaultVendorStore } = require('./vendorStore');
const enterpriseTrail = require('./enterpriseTrail');
const { createEnterpriseGrantRoutes } = require('./enterpriseGrants');
const { createNoLlsReconciler } = require('./noLlsReconcile');
const { createDefaultDonorStore } = require('./donorStore');
const { createAccountSecurityRoutes } = require('./accountSecurityApi');
const { createDefaultAccountSecurityStore } = require('./accountSecurityStore');
const { createDefaultMobilePushStore } = require('./mobilePushStore');
const { createMobilePushNotifier, createMobilePushRoutes } = require('./mobilePushApi');
const { createSmsSender } = require('./accountSecurity');
const { createDefaultScreeningGate } = require('./screeningGate');
const { createDeliveryLedger } = require('./deliveryLedger');
const { createXamanClient, readXamanConfig } = require('./xamanSignIn');
const { createEmailSender, deriveEmailKey, emailHash } = require('./emailLogin');
const { createDefaultCharityPortalStore } = require('./charityPortalStore');
const { createReviewerRoutes, createRegistryService } = require('./reviewerApi');
// Phase 2 care vouchers (zero PHI, Testnet only; compliance.js careVouchersDoor).
const { createCareRoutes, createCareGate } = require('./careApi');
const { createPgCareStore, createMemoryCareStore } = require('./careStore');
// VeriNow emergency relief (fail-closed behind VERINOW_TESTNET=enabled; Testnet only).
const { createVeriNowRoutes } = require('./verinowApi');
const { createPgVeriNowStore, createMemoryVeriNowStore } = require('./verinowStore');
// VeriPro Job Connector (fail-closed behind VERIPRO_TESTNET=enabled; Testnet only).
const { createVeriProRoutes } = require('./veriproApi');
const { createPgVeriProStore, createMemoryVeriProStore } = require('./veriproStore');
const { createNppesClient, createLeieLookup, getLeieStatus, createCareRegistryLookup } = require('./careScreening');
const { createDefaultReviewStore } = require('./reviewStore');
const { createRegistryLookup, getRegistryStatus, syncRegistryDatasets } = require('./registryDatasets');
const { rescreenVerifiedCharities } = require('./charityRescreen');
const {
  JsonDepthError,
  applySecurityHeaders,
  assertJsonDepth,
  createRateLimiter,
  rateLimitHeaders,
} = require('./securityHeaders');

function hashToken(token) {
  return createHash('sha256').update(token, 'utf8').digest();
}

function authenticate(request, tokenRecords) {
  const authorization = request.headers.authorization;
  const match = typeof authorization === 'string'
    ? /^Bearer ([A-Za-z0-9._~-]{32,})$/.exec(authorization)
    : null;

  if (!match) return null;

  const presentedHash = hashToken(match[1]);
  let principal = null;
  for (const record of tokenRecords) {
    if (!record || typeof record.keyHash !== 'string' || !/^[0-9a-fA-F]{64}$/.test(record.keyHash)) continue;
    const storedHash = Buffer.from(record.keyHash, 'hex');
    if (storedHash.length === presentedHash.length && timingSafeEqual(presentedHash, storedHash)) {
      principal = { tenantId: record.tenantId, scopes: record.scopes };
    }
  }
  return principal;
}

/** RFC 4180 CSV download (enterpriseTrail.js builds the escaped body). */
function sendCsv(response, body, filename, extraHeaders = {}) {
  response.writeHead(200, {
    ...extraHeaders,
    'content-type': 'text/csv; charset=utf-8',
    'content-disposition': `attachment; filename="${filename}"`,
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  response.end(body);
}

function sendJson(response, statusCode, body, headers = {}) {
  const serialized = JSON.stringify(body);
  response.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(serialized),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    ...headers,
  });
  response.end(serialized);
}

async function verifyApplicationChallenge(token, secret = process.env.TURNSTILE_SECRET_KEY, action = 'organization_application') {
  if (!secret) throw new Error('TURNSTILE_SECRET_KEY is not configured.');
  if (typeof token !== 'string' || !token) return false;

  const body = new URLSearchParams({ secret, response: token });
  const response = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body,
    signal: AbortSignal.timeout(5000),
  });
  if (!response.ok) throw new Error('Turnstile verification is unavailable.');
  const result = await response.json();
  const allowLocalhost = process.env.NODE_ENV !== 'production' && !process.env.RENDER && NETWORK !== 'mainnet';
  const hosts = ['verichar.net', 'www.verichar.net'];
  if (allowLocalhost) hosts.push('localhost', '127.0.0.1');
  return result.success === true
    && result.action === action
    && hosts.includes(result.hostname);
}

/** Turnstile check for the Charity Portal email sign-in form (its own widget action). */
function verifyCharityEmailChallenge(token) {
  return verifyApplicationChallenge(token, process.env.TURNSTILE_SECRET_KEY, 'charity_email_signin');
}
function verifyContactStartChallengeDefault(token) {
  return verifyApplicationChallenge(token, process.env.TURNSTILE_SECRET_KEY, 'account_contact_start');
}
function verifyVeriNowRegisterChallengeDefault(token) {
  return verifyApplicationChallenge(token, process.env.TURNSTILE_SECRET_KEY, 'verinow_register');
}
function verifyVeriProRegisterChallengeDefault(token) {
  return verifyApplicationChallenge(token, process.env.TURNSTILE_SECRET_KEY, 'veripro_register');
}

/** Xaman platform client when XAMAN_API_KEY and XAMAN_API_SECRET are set, else null. */
function defaultXamanClient(env = process.env) {
  const config = readXamanConfig(env);
  return config ? createXamanClient(config) : null;
}

/** Where Xaman returns the phone after signing: https, or localhost for development. */
function readPortalUrl(env = process.env) {
  const value = (env.CHARITY_PORTAL_URL || 'https://verichar.net/charity').trim();
  const url = new URL(value);
  const local = ['localhost', '127.0.0.1'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(local && url.protocol === 'http:')) {
    throw new Error('CHARITY_PORTAL_URL must be an https URL.');
  }
  url.search = '';
  url.hash = '';
  return url.toString();
}

/** The vendor page next to the charity portal (…/charity -> …/vendor, charity.html -> vendor.html). */
function siblingPortalUrl(portalUrl, page) {
  const url = new URL(portalUrl);
  url.pathname = /charity\.html$/.test(url.pathname)
    ? url.pathname.replace(/charity\.html$/, `${page}.html`)
    : url.pathname.replace(/charity\/?$/, page);
  if (!url.pathname.includes(page)) url.pathname = `/${page}`;
  return url.toString();
}

const PRODUCT_DOORS = Object.freeze({
  acceptDonation: assertMayAcceptDonation,
  issueTaxReceipt: assertMayIssueTaxReceipt,
  markCharityVerified: assertMayMarkCharityVerified,
  submitLedgerTransaction: assertMaySubmitLedgerTransaction,
});

function productDoor(pathname, method) {
  if (method !== 'POST') return null;
  if (pathname === '/v1/donations') return 'acceptDonation';
  if (pathname === '/v1/receipts') return 'issueTaxReceipt';
  if (/^\/v1\/charities\/[^/]+\/verify$/.test(pathname)) return 'markCharityVerified';
  if (/^\/v1\/networks\/[^/]+\/transactions$/.test(pathname)) return 'submitLedgerTransaction';
  return null;
}

function refuseProductDoor(response, action) {
  try {
    PRODUCT_DOORS[action]();
  } catch (error) {
    if (!(error instanceof ComplianceClosed)) throw error;
  }
  return sendJson(response, 403, { error: 'compliance_closed', action });
}

// Memoized per request: the care pre-hooks (careApi.js) read a body before the route that
// owns it, so a second read returns the same parsed value instead of an empty stream.
const BODY = Symbol('verichar.body');
async function readBody(request) {
  if (Object.prototype.hasOwnProperty.call(request, BODY)) return request[BODY];
  const value = await readBodyOnce(request);
  request[BODY] = value;
  return value;
}

async function readBodyOnce(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > 16 * 1024) {
      request.bodyTooLarge = true;
      request.resume();
      return null;
    }
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  if (!raw) return {};
  // Deeply nested payloads are refused before parsing: 400 invalid_json_depth.
  assertJsonDepth(raw);
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}


function decodePathAddress(encoded) {
  try {
    return decodeURIComponent(encoded);
  } catch {
    return null;
  }
}

function walletProofCreateError(error) {
  const message = error?.message || '';
  if (message === 'invalid_ein' || message === 'ein must be 9 digits') return 'invalid_ein';
  if (message.includes('classic XRPL address')) return 'invalid_address';
  if (message.includes('hostname') || message.includes('domain')) return 'invalid_domain';
  if (message.includes('ttlSeconds') || message.includes('lifetime')) return 'invalid_ttl';
  if (message.includes('nonce')) return 'invalid_nonce';
  return 'invalid_challenge';
}

function parseNetworkPath(pathname) {
  const gating = /^\/v1\/networks\/([^/]+)\/accounts\/([^/]+)\/gating$/.exec(pathname);
  if (gating) return { kind: 'gating', network: gating[1], encodedAddress: gating[2] };
  const expired = /^\/v1\/networks\/([^/]+)\/accounts\/([^/]+)\/expired-escrows$/.exec(pathname);
  if (expired) return { kind: 'expired-escrows', network: expired[1], encodedAddress: expired[2] };
  const credentials = /^\/v1\/networks\/([^/]+)\/credentials$/.exec(pathname);
  if (credentials) return { kind: 'credentials', network: credentials[1] };
  const account = /^\/v1\/networks\/([^/]+)\/accounts\/([^/]+)$/.exec(pathname);
  if (account) return { kind: 'account', network: account[1], encodedAddress: account[2] };
  return null;
}

const XAMAN_ESCROW_ROUTE = /^\/v1\/networks\/([^/]+)\/xaman\/escrow-payload$/;
const XAMAN_BODY_FIELDS = Object.freeze({
  account: 'account',
  destination: 'destination',
  destination_tag: 'destinationTag',
  amount_drops: 'amountDrops',
  condition: 'condition',
  cancel_after: 'cancelAfter',
  finish_after: 'finishAfter',
  identifier: 'identifier',
  instruction: 'instruction',
  return_url: 'returnUrl',
  expire_minutes: 'expireMinutes',
  audit_memo: null,
  check_destination: null,
});
const VENDOR_VERIFY_ROUTE = /^\/v1\/networks\/([^/]+)\/vendor-verification\/verify$/;
const CODE_HASH_RE = /^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/;
// Used only to evaluate the gate when no EscrowFinish is requested; never returned.
const EVALUATION_ONLY_CODE_HASH = '0'.repeat(40);

async function withTestnetClient(openTestnetClient, fn) {
  let client;
  try {
    client = await openTestnetClient();
    const value = await fn(client);
    if (client.isConnected()) {
      try {
        await client.disconnect();
      } catch {
        console.error('Failed to close XRPL Testnet connection.');
        return { error: 'testnet_unavailable' };
      }
    }
    return { value };
  } catch {
    if (client?.isConnected()) {
      try {
        await client.disconnect();
      } catch {
        console.error('Failed to close XRPL Testnet connection.');
      }
    }
    return { error: 'testnet_unavailable' };
  }
}

/** Registry datasets need Postgres; without DATABASE_URL the reviewer sees registry_unavailable. */
function defaultRegistryService(reviewStore, applicationDataKey) {
  if (!process.env.DATABASE_URL || typeof reviewStore.getPool !== 'function') return null;
  const pool = reviewStore.getPool();
  const lookup = createRegistryLookup(pool);
  return createRegistryService({
    pool,
    sync: syncRegistryDatasets,
    getStatus: getRegistryStatus,
    lookup,
    afterSync: async () => {
      let dataKey;
      try {
        dataKey = getApplicationDataKey(applicationDataKey);
      } catch {
        return;
      }
      await rescreenVerifiedCharities({ reviewStore, lookup, dataKey, trigger: 'after_sync' });
    },
  });
}

/** Postgres-backed care gate: registry datasets + HHS-OIG LEIE + NPPES + state licenses. */
function defaultCareGate(getPool, careStore, nppesClient, now) {
  let lookup = null;
  let careLookup = null;
  let leie = null;
  const ensure = () => {
    if (!lookup) { lookup = createRegistryLookup(getPool()); careLookup = createCareRegistryLookup(getPool()); leie = createLeieLookup(getPool()); }
  };
  return createCareGate({
    careStore, nppesClient, now,
    getStatus: (nowMs) => getRegistryStatus(getPool(), nowMs),
    getLeieStatus: (nowMs) => getLeieStatus(getPool(), nowMs),
    screenAddresses: (a) => { ensure(); return lookup.screenAddresses(a); },
    screenSamExclusions: (q) => { ensure(); return lookup.screenSamExclusions(q); },
    screenOfacNames: (n) => { ensure(); return careLookup.screenOfacNames(n); },
    screenLeie: (q) => { ensure(); return leie.screen(q); },
  });
}

function webauthnConfigFromEnv(env) {
  if (!env.WEBAUTHN_RP_ID && !env.WEBAUTHN_ORIGINS && !env.WEBAUTHN_ANDROID_ORIGINS) return null;
  return {
    rpId: env.WEBAUTHN_RP_ID || 'verichar.net',
    origins: String(env.WEBAUTHN_ORIGINS || 'https://verichar.net,https://www.verichar.net').split(',').map((o) => o.trim()).filter(Boolean),
    // The preview Android build is accepted on Testnet only.
    androidOrigins: String(env.WEBAUTHN_ANDROID_ORIGINS || '').split(',').map((o) => o.trim()).filter(Boolean)
      .filter((o) => o !== require('./webauthn').TESTNET_PREVIEW_ANDROID_ORIGIN || (NETWORK === 'testnet' && require('./webauthn').previewAndroidAllowed(env))),
    allowLocalhost: env.WEBAUTHN_ALLOW_LOCALHOST === 'true',
  };
}

function createApiServer({
  confidentialityAgreement,
  tokenRecords = API_TOKENS,
  corsOrigins = API_CORS_ORIGINS,
  openTestnetClient = connectClient,
  applicationStore = createApplicationStore(),
  applicationDataKey,
  verifyApplication = verifyApplicationChallenge,
  vendorTrust = readVendorTrustConfig(),
  codeHash = process.env.RENDER_GIT_COMMIT,
  now = Date.now,
  monitoringEnv = process.env,
  xrplProbe = createXrplProbe({ openTestnetClient }),
  railsEnv = process.env,
  rateLimiter = createRateLimiter({ env: process.env }),
  walletProofNonces = createDefaultNonceStore(),
  reviewStore = createDefaultReviewStore(process.env, {
    listVerifiedCharities: async () => (await applicationStore.listForReview())
      .filter((a) => a.kind === 'charity' && a.status === 'verified'),
  }),
  // A charity flagged by re-screening is treated as not publicly listable.
  resolveCharity = async (id) => {
    const application = await applicationStore.getForReview(id);
    if (!application) return null;
    const state = await reviewStore.getReviewState(id);
    return { ...application, flagged_at: application.flagged_at || state?.flaggedAt || null };
  },
  charityPortalStore = createDefaultCharityPortalStore(process.env, { resolveCharity }),
  registryService = defaultRegistryService(reviewStore, applicationDataKey),
  xamanClient = defaultXamanClient(process.env),
  emailSender = createEmailSender(process.env),
  verifyEmailChallenge = verifyCharityEmailChallenge,
  verifyContactStartChallenge = verifyContactStartChallengeDefault,
  verifyVeriNowChallenge = verifyVeriNowRegisterChallengeDefault,
  verifyVeriProChallenge = verifyVeriProRegisterChallengeDefault,
  portalUrl = readPortalUrl(process.env),
  deliveryStore = createDefaultDeliveryStore(process.env),
  deliveryLedger = createDeliveryLedger({ openClient: openTestnetClient }),
  donorStore = createDefaultDonorStore(process.env),
  checkoutQuote = null,
  accountSecurityStore = createDefaultAccountSecurityStore(process.env),
  // Mobile Companion M3: push devices + generic outbox (Testnet only; MOBILE_PUSH_ENABLED=true; direct APNs / FCM worker).
  mobilePushStore = createDefaultMobilePushStore(process.env, { getSession: (tokenHash) => accountSecurityStore.getSession(tokenHash) }),
  mobilePushEnv = process.env,
  smsSender = createSmsSender(process.env),
  // Mandatory passcode + 2FA on browser key / release steps. Only an explicit false in tests
  // or local development disables it; deployed services always enforce it.
  accountSecurityEnforced = require('./accountSecurityEnforcement').accountSecurityEnforcedFromEnv(process.env) || NETWORK === 'mainnet',
  // Passkey relying party for server-side WebAuthn step-up (accountSecurityApi.js): WEBAUTHN_RP_ID and
  // WEBAUTHN_ORIGINS (comma-separated exact origins). Unset: rpId verichar.net, https://verichar.net and
  // https://www.verichar.net. WEBAUTHN_ALLOW_LOCALHOST=true allows http://localhost only off Mainnet and off production.
  webauthnConfig = webauthnConfigFromEnv(process.env),
  screeningGate = createDefaultScreeningGate({
    env: process.env, network: NETWORK, getPool: typeof reviewStore.getPool === 'function' ? () => reviewStore.getPool() : null,
    getRegistryStatus, createRegistryLookup,
  }),
  // Vendor Portal v2 (profiles, carrier shipments, charity delivery notifications).
  vendorStore = createDefaultVendorStore(process.env),
  // Injected carrier lookup { track({ carrier, trackingNumber }) }; none by default (503, fail closed).
  carrierVerifier = null,
  carrierWebhookSecret = process.env.CARRIER_WEBHOOK_SECRET || null,
  // Screening dataset freshness for enterprise audit stamps (registry_sync_runs on Postgres).
  getScreeningDatasets = (process.env.DATABASE_URL && typeof reviewStore.getPool === 'function')
    ? (nowMs) => getRegistryStatus(reviewStore.getPool(), nowMs) : null,
  // Phase 2 care vouchers: store, fail-closed screening gate (null = every care route 503),
  // CMS NPPES client, and the env read for the Testnet door (CARE_VOUCHERS_TESTNET).
  careStore = (process.env.DATABASE_URL && typeof reviewStore.getPool === 'function')
    ? createPgCareStore({ getPool: () => reviewStore.getPool() }) : createMemoryCareStore(),
  nppesClient = createNppesClient(),
  careScreeningGate = (process.env.DATABASE_URL && typeof reviewStore.getPool === 'function')
    ? defaultCareGate(() => reviewStore.getPool(), careStore, nppesClient, now) : null,
  careEnv = process.env,
  // VeriNow emergency relief: store and env read for VERINOW_TESTNET (unset = fail-closed 503).
  verinowStore = (process.env.DATABASE_URL && typeof reviewStore.getPool === 'function')
    ? createPgVeriNowStore({ getPool: () => reviewStore.getPool() }) : createMemoryVeriNowStore(),
  verinowEnv = process.env,
  // VeriPro Job Connector: store and env read for VERIPRO_TESTNET (unset = fail-closed 503).
  veriproStore = (process.env.DATABASE_URL && typeof reviewStore.getPool === 'function')
    ? createPgVeriProStore({ getPool: () => reviewStore.getPool() }) : createMemoryVeriProStore(),
  veriproEnv = process.env,
} = {}) {
  // Memory mode (no DATABASE_URL) has no applications table, so a VeriNow relief anchor row
  // lives in the memory VeriNow store. Postgres keeps anchors in applications, unchanged.
  if (typeof verinowStore.getAnchorApplication === 'function') {
    const resolveStoredApplication = resolveCharity;
    resolveCharity = async (id) => {
      let application = null;
      try {
        application = await resolveStoredApplication(id);
      } catch (error) {
        if (process.env.DATABASE_URL) throw error;
      }
      if (application) return application;
      return verinowStore.getAnchorApplication(id);
    };
  }
  if (typeof veriproStore.getAnchorApplication === 'function') {
    const resolveStoredOrRelief = resolveCharity;
    resolveCharity = async (id) => {
      let application = null;
      try {
        application = await resolveStoredOrRelief(id);
      } catch (error) {
        if (process.env.DATABASE_URL) throw error;
      }
      if (application) return application;
      return veriproStore.getAnchorApplication(id);
    };
  }
  // Relief anchors do not carry the area-only setting of a charity using the same wallet.
  const resolveStoredApplicationPrivacy = resolveCharity;
  resolveCharity = async (id) => {
    const application = await resolveStoredApplicationPrivacy(id);
    if (!application || application.kind !== 'verinow_relief') return application;
    let hidden = protectedApplication(application);
    if (!hidden && verinowStore && typeof verinowStore.getApplicant === 'function') {
      const applicant = await verinowStore.getApplicant(application.id);
      if (applicant && applicant.applicationId && applicant.applicationId !== application.id) {
        hidden = protectedApplication(await resolveStoredApplicationPrivacy(applicant.applicationId));
      }
      if (!hidden && applicant && applicant.xrplAddress && applicant.xrplAddress !== application.xrpl_account) {
        hidden = typeof applicationStore.listCharityBiosForAccount !== 'function'
          || (await applicationStore.listCharityBiosForAccount(applicant.xrplAddress)).some(isProtectedCharity);
      }
    }
    if (!hidden && application.xrpl_account) {
      hidden = typeof applicationStore.listCharityBiosForAccount !== 'function'
        || (await applicationStore.listCharityBiosForAccount(application.xrpl_account)).some(isProtectedCharity);
    }
    if (!hidden) return application;
    const bio = presentBio(application.public_bio || application.bio || null) || {};
    return { ...application, public_bio: { ...bio, areaOnly: true } };
  };
  let accountDataKey = null;
  try {
    accountDataKey = Buffer.isBuffer(applicationDataKey) ? applicationDataKey
      : getApplicationDataKey(applicationDataKey === undefined ? process.env.APPLICATION_DATA_KEY : applicationDataKey);
  } catch { accountDataKey = null; }
  const handleAccount = createAccountSecurityRoutes({
    sendJson, readBody, store: accountSecurityStore, charityPortalStore, applicationDataKey: accountDataKey, emailSender, smsSender, xamanClient, now, pushDevices: mobilePushStore, deliveryStore,
    production: process.env.NODE_ENV === 'production' || Boolean(process.env.RENDER),
    webauthn: webauthnConfig,
    corsOrigins,
    verifyContactChallenge: verifyContactStartChallenge,
    applicationStore,
    resolveApplication: (id) => resolveCharity(id),
    controlledAddresses: () => controlledAddresses,
  });
  const pushNotifier = createMobilePushNotifier({ store: mobilePushStore, accountStore: accountSecurityStore, env: mobilePushEnv, network: NETWORK, now });
  const handleMobile = createMobilePushRoutes({
    sendJson, readBody, store: mobilePushStore, accountRoutes: handleAccount, notifier: pushNotifier, applicationDataKey: accountDataKey,
    env: mobilePushEnv, network: NETWORK, now,
  });
  // Fail closed at boot if any configured API token record has a malformed keyHash.
  if (!Array.isArray(tokenRecords)) {
    throw new Error('SECURITY: tokenRecords must be an array.');
  }
  for (const record of tokenRecords) {
    if (!record || typeof record.keyHash !== 'string' || !/^[0-9a-fA-F]{64}$/.test(record.keyHash)) {
      throw new Error('SECURITY: API token records require a 64-hex-char SHA-256 keyHash.');
    }
  }

  // Fail at boot, not per request, if the VeriChar-controlled address list is malformed.
  const controlledAddresses = parseControlledAddresses(railsEnv.VERICHAR_CONTROLLED_ADDRESSES_JSON || '[]');
  if (charityPortalStore && charityPortalStore.kind === 'memory' && typeof charityPortalStore.bindFundingStores === 'function') {
    charityPortalStore.bindFundingStores({
      donorStore: typeof donorStore.hasGiftRequestsForNeed === 'function' ? donorStore : null,
      deliveryStore: typeof deliveryStore.hasEscrowsForNeed === 'function' ? deliveryStore : null,
      careStore: careStore && typeof careStore.hasCareVouchersForNeed === 'function' ? careStore : null,
      veriproStore,
    });
    if (typeof veriproStore.bindClaimLimit === 'function') {
      veriproStore.bindClaimLimit((memberId) => charityPortalStore.memoryClaimLimitReached(memberId));
    }
  }
  if (charityPortalStore && charityPortalStore.kind === 'memory' && donorStore && typeof donorStore.bindCharityPortal === 'function') {
    donorStore.bindCharityPortal(charityPortalStore);
  }
  if (veriproStore && typeof veriproStore.bindDeletionEscrows === 'function'
      && charityPortalStore && typeof charityPortalStore.memoryNeed === 'function'
      && deliveryStore && typeof deliveryStore.fundedEscrows === 'function') {
    veriproStore.bindDeletionEscrows(() => deliveryStore.fundedEscrows().map((escrow) => ({
      escrow, need: charityPortalStore.memoryNeed(escrow.needId),
    })));
  }
  if (veriproStore && typeof veriproStore.bindDeletionClaims === 'function'
      && charityPortalStore && typeof charityPortalStore.releaseDeletedMemberClaims === 'function') {
    veriproStore.bindDeletionClaims((id, addresses, jobs, applicationId) =>
      charityPortalStore.releaseDeletedMemberClaims(id, addresses, jobs, applicationId));
    veriproStore.bindDeletionSnapshot(() => charityPortalStore.snapshotDeletion());
  }
  if (accountSecurityStore && typeof accountSecurityStore.bindVeriProStore === 'function'
      && veriproStore && typeof veriproStore.deleteMemberForWallet === 'function') {
    accountSecurityStore.bindVeriProStore(veriproStore);
  }
  if (charityPortalStore && typeof charityPortalStore.deleteSessionsForApplication === 'function'
      && veriproStore && typeof veriproStore.bindDeletionCleanup === 'function') {
    veriproStore.bindDeletionCleanup((applicationId, addresses, veriproApplications) => charityPortalStore.deleteSessionsForApplication(applicationId, addresses, veriproApplications));
    if (typeof charityPortalStore.bindSessionGuard === 'function'
        && typeof veriproStore.memoryMemberSessionAllowed === 'function') {
      charityPortalStore.bindSessionGuard((applicationId) => veriproStore.memoryMemberSessionAllowed(applicationId));
    }
  }
  const handleCharityPortal = createCharityPortalRoutes({
    sendJson,
    readBody,
    applicationStore,
    portalStore: charityPortalStore,
    walletProofNonces,
    applicationDataKey,
    now,
    controlledAddresses,
    resolveCharity,
    onWalletProof: (applicationId, account, atMs) => reviewStore.recordWalletProof(applicationId, account, atMs),
    xamanClient,
    emailSender,
    verifyEmailChallenge,
    portalUrl,
    corsOrigins,
    loadAccountSession: handleAccount.loadAccountSession,
    loadAccountSessionFromRequest: handleAccount.loadAccountSessionFromRequest,
    isAccountSessionFamilyLive: handleAccount.isAccountSessionFamilyLive,
    revokeAccountSession: handleAccount.revokeAccountSession,
    revokeAccountSessionFamily: handleAccount.revokeAccountSessionFamily,
  });
  const handleDeliveries = createDeliveryRoutes({
    sendJson,
    readBody,
    portalStore: charityPortalStore,
    deliveryStore,
    donorStore,
    resolveCharity,
    charityAuth: handleCharityPortal,
    applicationDataKey,
    ledger: deliveryLedger,
    xamanClient,
    now,
    codeHash,
    vendorTrust,
    vendorPortalUrl: siblingPortalUrl(portalUrl, 'vendor'),
    charityPortalUrl: portalUrl,
    accountGate: { enforced: accountSecurityEnforced !== false || !require('./accountSecurityEnforcement').mayDisableAccountSecurity() || NETWORK === 'mainnet', requireFullSession: handleAccount.requireFullSession, consumeStepUp: handleAccount.consumeStepUp },
    vendorStore,
    pushNotifier,
  });
  const quoteSigningSecret = process.env.CHECKOUT_QUOTE_SIGNING_KEY || (Buffer.isBuffer(accountDataKey) ? accountDataKey.toString('hex') : null);
  const quotePreviousSigningSecret = process.env.CHECKOUT_QUOTE_SIGNING_KEY_PREVIOUS || process.env.APPLICATION_DATA_KEY_PREVIOUS || null;
  const isProductionBoot = process.env.NODE_ENV === 'production' || Boolean(process.env.RENDER);
  const checkoutQuoteService = checkoutQuote || createCheckoutQuoteService({
    now,
    signingSecret: quoteSigningSecret,
    previousSigningSecret: quotePreviousSigningSecret,
    allowUnconfigured: !isProductionBoot,
  });
  const handleDonor = createDonorRoutes({
    sendJson,
    readBody,
    portalStore: charityPortalStore,
    deliveryStore,
    donorStore,
    resolveCharity,
    ledger: deliveryLedger,
    shared: handleDeliveries.shared,
    xamanClient,
    now,
    donorPortalUrl: siblingPortalUrl(portalUrl, 'donate'),
    charityAuth: handleCharityPortal,
    screeningGate,
    accountGate: { enforced: accountSecurityEnforced !== false || !require('./accountSecurityEnforcement').mayDisableAccountSecurity() || NETWORK === 'mainnet', requireFullSession: handleAccount.requireFullSession, consumeStepUp: handleAccount.consumeStepUp, requireDonorRecordsSession: handleAccount.requireDonorRecordsSession, signedAccount: handleAccount.signedAccount },
    giftSecretKey: Buffer.isBuffer(accountDataKey) ? accountDataKey : null,
    checkoutQuote: checkoutQuoteService,
  });
  const handleEnterpriseGrants = createEnterpriseGrantRoutes({
    sendJson,
    portalStore: charityPortalStore,
    deliveryStore,
    donorStore,
    shared: handleDeliveries.shared,
    requireRoleSession: handleAccount.requireRoleSession,
    ledger: deliveryLedger,
    xamanClient,
    screeningGate,
    enterprisePortalUrl: siblingPortalUrl(portalUrl, 'enterprise'),
    now,
    checkoutQuote: checkoutQuoteService,
  });
  const noLlsReconcile = createNoLlsReconciler({
    donorStore,
    deliveryStore,
    ledger: deliveryLedger,
    xamanClient,
    loadNeed: handleDeliveries.shared.loadNeed,
    linkFromLedger: handleDeliveries.shared.linkFromLedger,
    now,
  });
  const handleVendorPortal = createVendorPortalRoutes({
    sendJson,
    readBody,
    deliveryStore,
    vendorStore,
    portalStore: charityPortalStore,
    charityAuth: handleCharityPortal,
    requireRoleSession: handleAccount.requireRoleSession,
    donorStore,
    veriproStore,
    resolveCharity,
    carrierVerifier,
    carrierWebhookSecret,
    screeningGate,
    // Screening is off only on Testnet without a database (createDefaultScreeningGate returns null there).
    screeningRequired: Boolean(process.env.DATABASE_URL && process.env.DATABASE_URL.trim()) || NETWORK === 'mainnet',
    lookupVendorNames: async (address) => {
      if (!vendorStore || typeof vendorStore.listVendorNamesForAddress !== 'function') return [];
      return vendorStore.listVendorNamesForAddress(address);
    },
    now,
  });
  const trailLoader = enterpriseTrail.createTrailLoader({
    deliveryStore,
    portalStore: charityPortalStore,
    vendorStore,
    resolveCharity,
    applicationDataKey,
    reviewStore,
    screeningGate,
    getScreeningDatasets,
    now,
  });
  const handleReviewer = createReviewerRoutes({
    sendJson,
    readBody,
    authenticate: (request) => authenticate(request, tokenRecords),
    applicationStore,
    reviewStore,
    registry: registryService,
    applicationDataKey,
    now,
  });

  const handleCare = createCareRoutes({
    sendJson,
    readBody,
    careStore,
    portalStore: charityPortalStore,
    deliveryStore,
    donorStore,
    resolveCharity,
    charityAuth: handleCharityPortal,
    shared: handleDeliveries.shared,
    requireRoleSession: handleAccount.requireRoleSession,
    requireFullSession: handleAccount.requireFullSession,
    authenticateReviewer: (request) => authenticate(request, tokenRecords),
    ledger: deliveryLedger,
    codeHash,
    vendorTrust,
    careGate: careScreeningGate,
    nppesClient,
    applicationDataKey: accountDataKey,
    controlledAddresses,
    network: NETWORK,
    env: careEnv,
    now,
  });

  const handleVeriNow = createVeriNowRoutes({
    sendJson,
    resolveCharity,
    listCharityBiosForAccount: typeof applicationStore.listCharityBiosForAccount === 'function'
      ? (account) => applicationStore.listCharityBiosForAccount(account) : null,
    readBody,
    verinowStore,
    portalStore: charityPortalStore,
    deliveryStore,
    donorStore,
    vendorStore,
    authenticateReviewer: (request) => authenticate(request, tokenRecords),
    charityAuth: handleCharityPortal,
    screeningGate,
    emailSender,
    xamanClient,
    walletProofNonces,
    controlledAddresses,
    network: NETWORK,
    verifyChallenge: verifyVeriNowChallenge,
    env: verinowEnv,
    production: process.env.NODE_ENV === 'production' || Boolean(process.env.RENDER),
    corsOrigins,
    now,
  });

  const handleVeriPro = createVeriProRoutes({
    sendJson,
    readBody,
    veriproStore,
    portalStore: charityPortalStore,
    deliveryStore,
    donorStore,
    vendorStore,
    resolveCharity,
    authenticateReviewer: (request) => authenticate(request, tokenRecords),
    screeningGate,
    emailSender,
    xamanClient,
    walletProofNonces,
    deviceProofStore: accountSecurityStore,
    publicApiOrigin: process.env.PUBLIC_API_ORIGIN || null,
    controlledAddresses,
    network: NETWORK,
    verifyChallenge: verifyVeriProChallenge,
    env: veriproEnv,
    ...(confidentialityAgreement ? { confidentialityAgreement } : {}),
    production: process.env.NODE_ENV === 'production' || Boolean(process.env.RENDER),
    corsOrigins,
    now,
  });

  // Every response, including errors, 204 preflights, and 429s, carries the security
  // headers. Rate limiting runs before any route; unexpected errors answer a generic 500.
  const server = http.createServer(async (request, response) => {
    applySecurityHeaders(response);
    response.setHeader('vary', 'Origin');
    let pathname = '/';
    try {
      pathname = new URL(request.url, 'http://localhost').pathname;
    } catch {
      return sendJson(response, 400, { error: 'invalid_request' });
    }
    if (rateLimiter) {
      const limit = rateLimiter.check(request, pathname);
      for (const [name, value] of Object.entries(rateLimitHeaders(limit))) response.setHeader(name, value);
      if (!limit.allowed) {
        request.resume();
        return sendJson(response, 429, { error: 'rate_limited' });
      }
    }
    try {
      return await handleRequest(request, response);
    } catch (error) {
      if (response.headersSent) {
        response.destroy();
        return undefined;
      }
      if (error instanceof JsonDepthError) {
        return sendJson(response, 400, { error: 'invalid_json_depth' });
      }
      console.error('Unhandled API error.');
      return sendJson(response, 500, { error: 'internal_error' });
    }
  });

  async function handleRequest(request, response) {
    const url = new URL(request.url, 'http://localhost');
    const origin = request.headers.origin;
    // /v1/mobile/* is for the native companion app only: no CORS allow headers, so no web page can call it.
    if (origin && corsOrigins.includes(origin) && !url.pathname.startsWith('/v1/mobile/')) {
      response.setHeader('access-control-allow-origin', origin);
      response.setHeader('access-control-allow-credentials', 'true');
      response.setHeader('access-control-allow-methods', 'GET, POST, PUT, PATCH, OPTIONS');
      response.setHeader('access-control-allow-headers', 'authorization, content-type, x-verichar-account-session, x-verichar-csrf');
      response.setHeader('access-control-expose-headers', 'x-verichar-export-hash, content-disposition');
      response.setHeader('access-control-max-age', '600');
    }

    if (request.method === 'OPTIONS') {
      response.writeHead(204);
      return response.end();
    }

    if (request.method === 'GET' && url.pathname === '/healthz') {
      const corsHeaders = { vary: 'Origin' };
      if (corsOrigins.includes(origin)) {
        corsHeaders['access-control-allow-origin'] = origin;
      }
      return sendJson(response, 200, { status: 'ok' }, corsHeaders);
    }

    if (request.method === 'GET' && url.pathname === '/v1/public/charities') {
      try {
        const rows = await applicationStore.listPublicCharities();
        const compare = (a, b) => {
          const x = String(a == null ? '' : a), y = String(b == null ? '' : b);
          return x < y ? -1 : x > y ? 1 : 0;
        };
        const charities = rows.map((row) => {
          const { bio, ...charity } = row;
          const hasBio = Object.prototype.hasOwnProperty.call(row, 'bio') && bio !== undefined;
          const view = !hasBio || isProtectedCharity(bio) ? { name: PROTECTED_CHARITY, summary: '' } : charity;
          return { id: row.id, view };
        }).sort((a, b) => compare(a.view.name, b.view.name) || compare(a.id, b.id))
          .map((entry) => entry.view);
        return sendJson(response, 200, { charities });
      } catch {
        console.error('Public charity directory request failed.');
        return sendJson(response, 503, { error: 'application_service_unavailable' });
      }
    }

    // Charity bio page data (donate.html?charity=<id>): public text, an area-only location for
    // charities that chose it (never a street address then), and a Google Maps link (charityBio.js).
    const bioMatch = /^\/v1\/public\/charities\/([0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$/i.exec(url.pathname);
    if (bioMatch) {
      if (request.method !== 'GET') return sendJson(response, 405, { error: 'method_not_allowed' }, { allow: 'GET' });
      try {
        const row = typeof applicationStore.getPublicCharity === 'function'
          ? await applicationStore.getPublicCharity(bioMatch[1].toLowerCase()) : null;
        if (!row) return sendJson(response, 404, { error: 'charity_not_found' });
        const charity = publicBioView(row);
        if (isProtectedCharity(row.bio)) {
          delete charity.id;
          const area = formatArea(charityArea(row.bio)) || '';
          Object.assign(charity, {
            name: PROTECTED_CHARITY, summary: '', about: '', website: '',
            location: charity.location ? { areaOnly: true, place: area, area, country: charity.location.country } : null,
            mapsUrl: null,
          });
        }
        return sendJson(response, 200, { network: NETWORK, charity });
      } catch {
        console.error('Public charity bio request failed.');
        return sendJson(response, 503, { error: 'application_service_unavailable' });
      }
    }

    // Phase 2 care vouchers (zero PHI, Testnet only): /v1/care/*, /v1/clinician/*,
    // /v1/reviewer/clinicians/*, plus care-need guards on the shared donor / custody /
    // delivery / shipment routes (careApi.js). Answers true only when it handled the request.
    if (await handleCare(request, response, url)) return undefined;

    // VeriNow emergency relief (Testnet only, fail-closed behind VERINOW_TESTNET=enabled):
    // /v1/verinow/* plus relief-need guards on shared donor / custody / delivery / rollover routes.
    if (await handleVeriNow(request, response, url)) return undefined;

    // VeriPro Job Connector (Testnet only, fail-closed behind VERIPRO_TESTNET=enabled):
    // /v1/veripro/* plus pro-job guards on shared donor / custody / delivery / rollover routes.
    if (await handleVeriPro(request, response, url)) return undefined;

    // Vendor Portal v2 (Testnet): profile, plain-English analytics, UPS / USPS / FedEx tracking,
    // the carrier adapter hook, and the charity's carrier-delivered notices (vendorPortalApi.js).
    if (url.pathname.startsWith('/v1/vendor/') || url.pathname === '/v1/shipping/carrier-events'
      || url.pathname === '/v1/charity/delivery-notifications' || url.pathname.startsWith('/v1/charity/delivery-notifications/')) {
      if (await handleVendorPortal(request, response, url)) return undefined;
    }

    // Delivery confirmation (Testnet): gifts, vendor proof, charity decision (deliveryApi.js).
    if (url.pathname.startsWith('/v1/deliveries/') || url.pathname.startsWith('/v1/charity/deliveries')
      || url.pathname === '/v1/charity/records' || url.pathname === '/v1/charity/records.csv') {
      if (await handleDeliveries(request, response, url)) return undefined;
    }

    // Donors (Testnet): give from your own wallet with a release lock made on your device, track
    // gifts; each need's vendor and charity release keys, sealed release kits, the charity's
    // re-locked half, and the vendor's release queue (donorApi.js, own-oracle model).
    if (url.pathname.startsWith('/v1/donor/') || url.pathname.startsWith('/v1/custody/')) {
      if (await handleDonor(request, response, url)) return undefined;
    }

    // Account & Privacy Settings: passcode, 2FA (mandatory for charity, vendor and enterprise;
    // optional for donors), zero-knowledge key vault.
    if (url.pathname.startsWith('/v1/account/')) {
      if (await handleAccount(request, response, url)) return undefined;
    }

    // Mobile companion push devices (Testnet, charity + vendor, generic text only): mobilePushApi.js.
    if (url.pathname.startsWith('/v1/mobile/')) {
      if (await handleMobile(request, response, url)) return undefined;
    }

    // Charity Portal (Testnet): wallet sign-in, sessions, and itemized needs (charityPortalApi.js).
    if (url.pathname.startsWith('/v1/charity/') || url.pathname === '/v1/public/needs') {
      if (await handleCharityPortal(request, response, url)) return undefined;
    }

    // Reviewer workflow: checklist, screening, manual checks, status, datasets (reviewerApi.js).
    if (url.pathname.startsWith('/v1/reviewer/')) {
      if (await handleReviewer(request, response, url)) return undefined;
    }

    if (request.method === 'GET' && url.pathname === '/v1/waitlist/milestones') {
      return sendJson(response, 200, listMilestones());
    }

    if (url.pathname === '/v1/mainnet/readiness') {
      if (request.method !== 'GET') {
        response.setHeader('allow', 'GET');
        return sendJson(response, 405, { error: 'method_not_allowed' });
      }
      return sendJson(response, 200, evaluateMainnetReadiness());
    }

    // Public, read-only operational health for uptime monitors: booleans and statuses only.
    if (url.pathname === '/v1/monitoring/status') {
      if (request.method !== 'GET') {
        response.setHeader('allow', 'GET');
        return sendJson(response, 405, { error: 'method_not_allowed' });
      }
      const { httpStatus, body } = await evaluateOperationalStatus({
        env: monitoringEnv,
        applicationStore,
        xrplProbe,
        skipXrpl: url.searchParams.get('xrpl') === 'skip',
        now,
        codeHash,
      });
      return sendJson(response, httpStatus, body);
    }

    // Enterprise grants (enterpriseGrants.js): the company funds a verified need from its own
    // linked wallet in Xaman. Full enterprise session required; zero custody.
    if (url.pathname.startsWith('/v1/enterprise/needs/') || url.pathname.startsWith('/v1/enterprise/grants/')) {
      if (await handleEnterpriseGrants(request, response, url)) return undefined;
    }

    // Enterprise audit trail (enterpriseTrail.js): universal search and JSON / CSV / IRS-ready
    // CSV exports over the company's OWN gifts (escrows its enterprise account owns). Always
    // needs a FULL enterprise account session (passcode + 2-step), whatever the enforcement
    // flag: this is private data. Read-only; nothing is signed, submitted, or moved.
    if (url.pathname === '/v1/enterprise/trail/search' || url.pathname === '/v1/enterprise/trail/export') {
      if (request.method !== 'GET') {
        response.setHeader('allow', 'GET');
        return sendJson(response, 405, { error: 'method_not_allowed' });
      }
      const ctx = await handleAccount.requireRoleSession(request, response, { role: 'enterprise' });
      if (!ctx) return undefined;
      const isExport = url.pathname.endsWith('/export');
      let query;
      try {
        query = enterpriseTrail.parseTrailQuery(url.searchParams, { allowFormat: isExport });
      } catch (error) {
        if (error instanceof enterpriseTrail.TrailQueryError) return sendJson(response, 400, { error: error.code, param: error.param });
        throw error;
      }
      const owner = ctx.account.address;
      const { records, nowMs, truncated } = await trailLoader.load(owner);
      if (!isExport) {
        const { total, results } = enterpriseTrail.searchTrail(records, query);
        return sendJson(response, 200, {
          network: NETWORK,
          organizationAccount: owner,
          filters: enterpriseTrail.echoQuery(query),
          total,
          limit: query.limit,
          offset: query.offset,
          truncated,
          results,
        });
      }
      const stamp = new Date(nowMs).toISOString().slice(0, 10).replace(/-/g, '');
      const sorted = enterpriseTrail.sortTrail(enterpriseTrail.filterTrail(records, query), query.sort);
      if (query.format === 'csv' || query.format === 'irs_csv') {
        const csv = query.format === 'csv' ? enterpriseTrail.toCsv(sorted) : enterpriseTrail.toIrsCsv(sorted);
        const name = query.format === 'csv' ? 'audit-trail' : 'irs-substantiation';
        return sendCsv(response, csv, `verichar-${name}-${NETWORK}-${stamp}.csv`, { 'x-verichar-export-hash': enterpriseTrail.csvHash(csv) });
      }
      const exported = { ...enterpriseTrail.buildExport(records, query, { owner, nowMs }), truncated };
      return sendJson(response, 200, exported, { 'x-verichar-export-hash': exported.export_hash });
    }

    // Public, read-only specs: exactly what VeriChar checks, and the enterprise report schema.
    const readOnlySpecs = {
      '/v1/verification-standards': getVerificationStandards,
      '/v1/enterprise/analytics-schema': getAnalyticsSchema,
      '/v1/enterprise/portal-config': getPortalConfig,
      '/v1/donation-rails': () => getDonationRailsCatalog(railsEnv),
    };
    if (Object.hasOwn(readOnlySpecs, url.pathname)) {
      if (request.method !== 'GET') {
        response.setHeader('allow', 'GET');
        return sendJson(response, 405, { error: 'method_not_allowed' });
      }
      return sendJson(response, 200, readOnlySpecs[url.pathname]());
    }

    // Enterprise portal: stateless policy validation and the auditable random charity
    // chooser. Nothing is stored, signed, submitted, or moved; secrets are refused.
    // With ACCOUNT_SECURITY_ENFORCED=true (always on Mainnet) these enterprise actions need a
    // FULL enterprise account session (passcode + 2-step) in X-VeriChar-Account-Session. The
    // read-only GET specs above stay public, and donor giving routes are never gated.
    const enterpriseActions = {
      '/v1/enterprise/policy/validate': (body) => {
        const result = validatePolicy(body);
        return { status: result.valid ? 200 : 422, result };
      },
      '/v1/enterprise/charity-matcher': (body) => ({ status: 200, result: matchCharities(body, { nowMs: now() }) }),
    };
    if (Object.hasOwn(enterpriseActions, url.pathname)) {
      if (request.method !== 'POST') {
        response.setHeader('allow', 'POST');
        return sendJson(response, 405, { error: 'method_not_allowed' });
      }
      if ((accountSecurityEnforced !== false || !require('./accountSecurityEnforcement').mayDisableAccountSecurity() || NETWORK === 'mainnet') && !(await handleAccount.requireRoleSession(request, response, { role: 'enterprise' }))) return undefined;
      const body = await readBody(request);
      if (body === null || typeof body !== 'object' || Array.isArray(body)) {
        return sendJson(response, 400, { error: 'invalid_json_or_body_too_large' });
      }
      try {
        const { status, result } = enterpriseActions[url.pathname](body);
        return sendJson(response, status, result);
      } catch (error) {
        if (error instanceof PortalError) {
          const payload = { error: error.code };
          if (error.code === 'unknown_field') payload.field = error.message;
          return sendJson(response, 400, payload);
        }
        throw error;
      }
    }

    // Stateless, unsigned Xaman sign request for a donor's own conditional EscrowCreate.
    // VeriChar never signs, submits, stores, or calls Xaman here.
    const xamanEscrow = XAMAN_ESCROW_ROUTE.exec(url.pathname);
    if (xamanEscrow) {
      if (xamanEscrow[1] !== NETWORK) {
        return sendJson(response, 404, { error: 'network_unavailable' });
      }
      if (request.method !== 'POST') {
        response.setHeader('allow', 'POST');
        return sendJson(response, 405, { error: 'method_not_allowed' });
      }
      const body = await readBody(request);
      if (body === null || typeof body !== 'object' || Array.isArray(body)) {
        return sendJson(response, 400, { error: 'invalid_json_or_body_too_large' });
      }
      const params = {};
      try {
        assertNoDonorSecrets(body, 'body');
        for (const [key, value] of Object.entries(body)) {
          if (!Object.hasOwn(XAMAN_BODY_FIELDS, key)) {
            return sendJson(response, 400, { error: 'unknown_field', field: key });
          }
          if (XAMAN_BODY_FIELDS[key]) params[XAMAN_BODY_FIELDS[key]] = value;
        }
        if (body.audit_memo === true) {
          if (!(typeof codeHash === 'string' && CODE_HASH_RE.test(codeHash))) {
            return sendJson(response, 503, { error: 'code_hash_unavailable' });
          }
          params.memo = { codeHash };
        } else if (body.audit_memo !== undefined && body.audit_memo !== false) {
          return sendJson(response, 400, { error: 'invalid_memo' });
        }
        if (body.check_destination !== undefined && typeof body.check_destination !== 'boolean') {
          return sendJson(response, 400, { error: 'invalid_check_destination' });
        }
        params.nowMs = now();
        params.controlledAddresses = controlledAddresses;
        // Validate everything offline first; then always read the destination's on-ledger
        // flags (lsfRequireDestTag, lsfDepositAuth) for a well-formed request. check_destination
        // is still accepted for older clients but no longer turns the ledger check off.
        let payload = buildXamanEscrowPayload(params);
        let destinationChecks = { checked_on_ledger: false };
        {
          const lookup = await withTestnetClient(openTestnetClient, (client) => (
            readDestinationRequirements(client, params.destination)
          ));
          if (lookup.error) return sendJson(response, 502, { error: lookup.error });
          if (!lookup.value.exists) return sendJson(response, 400, { error: 'destination_not_found' });
          params.destinationRequirements = lookup.value;
          payload = buildXamanEscrowPayload(params);
          destinationChecks = {
            checked_on_ledger: true,
            require_dest_tag: lookup.value.requireDestTag,
            deposit_auth: lookup.value.depositAuth,
            ...(lookup.value.depositAuth
              ? { finish_requires: 'destination_or_preauthorized_finisher' }
              : {}),
          };
        }
        return sendJson(response, 200, {
          network: NETWORK,
          destination_checks: destinationChecks,
          xaman_payload: payload,
          xaman_endpoint: XAMAN_PAYLOAD_ENDPOINT,
          xaman_api_status: typeof railsEnv.XAMAN_API_KEY === 'string' && railsEnv.XAMAN_API_KEY.trim()
            ? 'adapter_configured_pending_launch'
            : 'adapter_ready_unconfigured',
          posted_to_xaman: false,
          signed_by_verichar: false,
          submitted_by_verichar: false,
          stored: false,
          fulfillment_included: false,
        });
      } catch (error) {
        if (error instanceof DonationRailError) {
          return sendJson(response, 400, { error: error.code });
        }
        throw error;
      }
    }

    const vendorVerify = VENDOR_VERIFY_ROUTE.exec(url.pathname);
    if (vendorVerify) {
      if (vendorVerify[1] !== NETWORK) {
        return sendJson(response, 404, { error: 'network_unavailable' });
      }
      if (request.method !== 'POST') {
        response.setHeader('allow', 'POST');
        return sendJson(response, 405, { error: 'method_not_allowed' });
      }
      const body = await readBody(request);
      if (body === null || typeof body !== 'object' || Array.isArray(body)) {
        return sendJson(response, 400, { error: 'invalid_json_or_body_too_large' });
      }
      try {
        assertNoSecretKeys(body, 'body');
      } catch {
        // Seeds, keys, preimages, and fulfillments are never accepted, not even to check.
        return sendJson(response, 400, { error: 'secret_fields_not_accepted' });
      }

      const prepare = body.prepare_escrow_finish === true;
      if (prepare && !(typeof codeHash === 'string' && CODE_HASH_RE.test(codeHash))) {
        return sendJson(response, 503, { error: 'code_hash_unavailable' });
      }
      if (prepare && (typeof body.finisher !== 'string' || !xrpl.isValidClassicAddress(body.finisher))) {
        return sendJson(response, 400, { error: 'invalid_finisher' });
      }

      let escrow = body.escrow;
      let escrowSource = 'caller_supplied';
      let destinationCheck = null;
      if (body.verify_on_ledger === true) {
        const principal = authenticate(request, tokenRecords);
        if (!principal) return sendJson(response, 401, { error: 'unauthorized' });
        if (!principal.scopes.includes('ledger:read')) {
          return sendJson(response, 403, { error: 'insufficient_scope' });
        }
        const owner = escrow && escrow.owner;
        const sequence = escrow && escrow.sequence;
        if (typeof owner !== 'string' || !xrpl.isValidClassicAddress(owner)
          || !Number.isInteger(sequence) || sequence < 1) {
          return sendJson(response, 400, { error: 'invalid_escrow' });
        }
        const lookup = await withTestnetClient(openTestnetClient, async (client) => {
          const facts = await fetchEscrowFacts(client, { owner, sequence });
          // X-4: before handing out an EscrowFinish, confirm the destination's
          // DepositAuth setting lets this finisher finish it (else tecNO_PERMISSION).
          const finishCheck = facts && prepare && facts.destination
            ? await checkEscrowFinishAllowed(client, { destination: facts.destination, finisher: body.finisher })
            : null;
          return { facts, finishCheck };
        });
        if (lookup.error) return sendJson(response, 502, { error: lookup.error });
        if (!lookup.value.facts) return sendJson(response, 404, { error: 'escrow_not_found' });
        escrow = lookup.value.facts;
        escrowSource = 'testnet_ledger';
        destinationCheck = lookup.value.finishCheck;
      }

      const gate = evaluateVendorReleaseGate({
        tier: body.tier,
        proof: body.proof,
        escrow,
        finisher: prepare ? body.finisher : (escrow && escrow.owner),
        codeHash: prepare ? codeHash : EVALUATION_ONLY_CODE_HASH,
        trust: vendorTrust,
        nowMs: now(),
      });
      const result = {
        network: NETWORK,
        tier: gate.tier,
        release_authorized: gate.release_authorized,
        reason: gate.reason,
        verification: gate.verification || null,
        escrow_source: escrowSource,
        destination_checks: destinationCheck
          ? {
            checked_on_ledger: true,
            require_dest_tag: destinationCheck.requireDestTag,
            deposit_auth: destinationCheck.depositAuth,
            finisher_authorized: destinationCheck.finisherAuthorized,
          }
          : { checked_on_ledger: false },
        escrow: gate.escrow || null,
        audit_event: gate.audit_event || null,
        audit_data: gate.audit_data || null,
        unsigned_escrow_finish: null,
        fulfillment_required: gate.release_authorized ? true : null,
        signed_by_verichar: false,
        stored: false,
      };
      if (gate.release_authorized && destinationCheck && !destinationCheck.allowed) {
        // Fail closed: an EscrowFinish this finisher cannot land is never handed out.
        result.release_authorized = false;
        result.reason = destinationCheck.reason;
        result.fulfillment_required = null;
      } else if (prepare && gate.release_authorized) {
        result.unsigned_escrow_finish = gate.unsigned_escrow_finish;
      }
      return sendJson(response, 200, result);
    }

    if (request.method === 'POST' && url.pathname === '/v1/applications') {
      const body = await readBody(request);
      if (body === null) {
        return sendJson(response, 400, { error: 'invalid_json_or_body_too_large' });
      }

      try {
        if (!await verifyApplication(body.challengeToken)) {
          return sendJson(response, 400, { error: 'invalid_application_challenge' });
        }
      } catch {
        console.error('Application challenge verification failed.');
        return sendJson(response, 503, { error: 'application_intake_unavailable' });
      }

      let application;
      try {
        application = validateApplication(body);
      } catch (error) {
        if (error.message.startsWith('invalid_')) {
          return sendJson(response, 400, { error: error.message });
        }
        throw error;
      }

      let encryptedPrivateData;
      let applicationId;
      let walletLinkHash = null;
      let contactEmailHash = null;
      try {
        const dataKey = getApplicationDataKey(applicationDataKey);
        applicationId = randomUUID();
        encryptedPrivateData = encryptPrivateData(application.privateData, dataKey, { id: applicationId, kind: application.kind });
        // Lets the Charity Portal find this application from a proven (EIN, wallet) pair.
        walletLinkHash = walletLinkHashForApplication(
          deriveWalletLinkKey(dataKey),
          application.kind,
          application.privateData
        );
        // Lets a charity request an email sign-in code (emailLogin.js); HMAC only.
        if (application.kind === 'charity') {
          contactEmailHash = emailHash(deriveEmailKey(dataKey), application.privateData.contactEmail);
        }
      } catch {
        console.error('Application private-data encryption is unavailable.');
        return sendJson(response, 503, { error: 'application_intake_unavailable' });
      }

      try {
        const created = await applicationStore.create(
          { ...application, id: applicationId, walletLinkHash, contactEmailHash },
          encryptedPrivateData
        );
        return sendJson(response, 201, {
          application: {
            id: created.id,
            kind: created.kind,
            status: created.status,
            createdAt: created.created_at,
          },
        });
      } catch {
        console.error('Application persistence failed.');
        return sendJson(response, 503, { error: 'application_service_unavailable' });
      }
    }

    const uuidPattern = '[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';
    // POST /v1/reviewer/applications/:id/status is handled in reviewerApi.js (checklist gate).
    const reviewerIrsStatusRoute = new RegExp(
      `^/v1/reviewer/applications/(${uuidPattern})/irs-status$`,
      'i'
    ).exec(url.pathname);
    if (request.method === 'GET' && reviewerIrsStatusRoute) {
      const principal = authenticate(request, tokenRecords);
      if (!principal) return sendJson(response, 401, { error: 'unauthorized' });
      if (!principal.scopes.includes('applications:review')) {
        return sendJson(response, 403, { error: 'insufficient_scope' });
      }

      try {
        const application = await applicationStore.getForReview(reviewerIrsStatusRoute[1]);
        if (!application) return sendJson(response, 404, { error: 'application_not_found' });
        if (application.kind !== 'charity') {
          return sendJson(response, 409, { error: 'not_a_charity_application' });
        }
        const privateData = decryptPrivateData(
          application,
          getApplicationDataKey(applicationDataKey)
        );
        const irsRecord = await applicationStore.getIrsEoBmfRecordByEin(privateData.taxId);
        return sendJson(response, 200, { applicationId: application.id, irsRecord });
      } catch {
        console.error('Reviewer IRS record lookup failed.');
        return sendJson(response, 503, { error: 'application_service_unavailable' });
      }
    }


    if (
      url.pathname === '/v1/wallet-proof/challenge'
      || url.pathname === '/v1/wallet-proof/verify'
    ) {
      if (request.method !== 'POST') {
        response.setHeader('allow', 'POST');
        return sendJson(response, 405, { error: 'method_not_allowed' });
      }

      const body = await readBody(request);
      if (body === null) {
        return sendJson(response, 400, { error: 'invalid_json_or_body_too_large' });
      }

      if (url.pathname === '/v1/wallet-proof/challenge') {
        const options = { address: body.address, ein: body.ein, nowMs: now() };
        if (body.domain !== undefined) options.domain = body.domain;
        if (body.ttlSeconds !== undefined) options.ttlSeconds = body.ttlSeconds;
        let challenge;
        try {
          challenge = createOwnershipChallenge(options);
        } catch (error) {
          return sendJson(response, 400, { error: walletProofCreateError(error) });
        }
        const hash = challengeHash(challenge);
        try {
          // Server-bound, single-use: /verify accepts only nonces recorded here.
          await walletProofNonces.issue({ nonce: challenge.nonce, challengeHash: hash, expiresAt: challenge.expiresAt });
        } catch {
          console.error('Wallet-proof nonce could not be recorded.');
          return sendJson(response, 503, { error: 'wallet_proof_unavailable' });
        }
        return sendJson(response, 200, {
          challenge,
          message: challengeMessage(challenge),
          messageHex: challengeMessageHex(challenge),
          challengeHash: hash,
        });
      }

      const nowMs = now();
      const result = verifyOwnershipProof({
        challenge: body.challenge,
        publicKey: body.publicKey,
        signature: body.signature,
        nowMs,
      });
      // Only a cryptographically valid proof consumes its nonce, so a bad signature
      // cannot burn someone else's challenge. Replays and self-built challenges fail.
      if (result.valid) {
        let consumed;
        try {
          consumed = await walletProofNonces.consume({
            nonce: body.challenge.nonce,
            challengeHash: result.challengeHash,
            nowMs,
          });
        } catch {
          console.error('Wallet-proof nonce check failed.');
          return sendJson(response, 503, { error: 'wallet_proof_unavailable' });
        }
        if (!consumed.ok) {
          return sendJson(response, 200, { ...result, valid: false, reason: consumed.reason });
        }
      }
      return sendJson(response, 200, result);
    }

    const door = productDoor(url.pathname, request.method);
    if (door) {
      return refuseProductDoor(response, door);
    }

    if (request.method !== 'GET') {
      response.setHeader('allow', 'GET');
      return sendJson(response, 405, { error: 'method_not_allowed' });
    }

    const principal = authenticate(request, tokenRecords);
    if (!principal) {
      return sendJson(response, 401, { error: 'unauthorized' });
    }

    const reviewerUpdatePreviewRoute = new RegExp(
      `^/v1/reviewer/applications/(${uuidPattern})/update-preview$`,
      'i'
    ).exec(url.pathname);
    if (reviewerUpdatePreviewRoute) {
      if (!principal.scopes.includes('applications:review')) {
        return sendJson(response, 403, { error: 'insufficient_scope' });
      }

      const requestedStage = url.searchParams.get('stage');
      let stage = CURRENT_STAGE;
      if (requestedStage !== null && requestedStage !== '') {
        if (!STAGES.includes(requestedStage)) {
          return sendJson(response, 400, { error: 'invalid_stage' });
        }
        stage = requestedStage;
      }

      try {
        const application = await applicationStore.getForReview(reviewerUpdatePreviewRoute[1]);
        if (!application) return sendJson(response, 404, { error: 'application_not_found' });
        const privateData = decryptPrivateData(
          application,
          getApplicationDataKey(applicationDataKey)
        );
        const preview = buildMilestoneUpdate({
          track: application.kind,
          stage,
          applicant: privateData,
        });
        return sendJson(response, 200, {
          applicationId: application.id,
          currentStage: CURRENT_STAGE,
          ...preview,
        });
      } catch (error) {
        if (error.message === 'invalid_track' || error.message === 'invalid_stage') {
          return sendJson(response, 400, { error: error.message });
        }
        console.error('Waitlist update preview failed.');
        return sendJson(response, 503, { error: 'application_service_unavailable' });
      }
    }

    if (
      url.pathname === '/v1/reviewer/applications'
      || new RegExp(`^/v1/reviewer/applications/${uuidPattern}$`, 'i').test(url.pathname)
    ) {
      if (!principal.scopes.includes('applications:review')) {
        return sendJson(response, 403, { error: 'insufficient_scope' });
      }
      try {
        if (url.pathname === '/v1/reviewer/applications') {
          const applications = await applicationStore.listForReview();
          const key = getApplicationDataKey(applicationDataKey);
          return sendJson(response, 200, {
            applications: applications.map((application) => {
              const privateData = decryptPrivateData(application, key);
              return {
                id: application.id,
                kind: application.kind,
                name: privateData.organizationName || privateData.contactName,
                status: application.status,
                flagged: Boolean(application.flagged_at),
                createdAt: application.created_at,
                updatedAt: application.updated_at,
              };
            }),
          });
        }
        const id = url.pathname.split('/').pop();
        const application = await applicationStore.getForReview(id);
        if (!application) return sendJson(response, 404, { error: 'application_not_found' });
        const privateData = decryptPrivateData(
          application,
          getApplicationDataKey(applicationDataKey)
        );
        return sendJson(response, 200, {
          application: {
            id: application.id,
            kind: application.kind,
            name: privateData.organizationName,
            summary: application.public_summary,
            xrplAccount: application.xrpl_account,
            publicListing: application.public_listing,
            status: application.status,
            createdAt: application.created_at,
            updatedAt: application.updated_at,
            privateData,
          },
        });
      } catch {
        console.error('Reviewer application lookup failed.');
        return sendJson(response, 503, { error: 'application_service_unavailable' });
      }
    }

    if (url.pathname === '/v1/tenant') {
      if (!principal.scopes.includes('tenant:read')) {
        return sendJson(response, 403, { error: 'insufficient_scope' });
      }
      return sendJson(response, 200, {
        tenantId: principal.tenantId,
        scopes: principal.scopes,
      });
    }

    const networkPath = parseNetworkPath(url.pathname);
    if (!networkPath) {
      return sendJson(response, 404, { error: 'not_found' });
    }
    if (networkPath.network !== NETWORK) {
      return sendJson(response, 404, { error: 'network_unavailable' });
    }
    if (!principal.scopes.includes('ledger:read')) {
      return sendJson(response, 403, { error: 'insufficient_scope' });
    }

    if (networkPath.kind === 'credentials') {
      // Mainnet policy switch (counsel-gated, default off). Testnet is unchanged.
      if (!credentialsAllowed(NETWORK)) return sendJson(response, 404, { error: 'network_unavailable' });
      const issuer = url.searchParams.get('issuer');
      const subject = url.searchParams.get('subject');
      const typeParam = url.searchParams.get('type');
      const credentialType = typeParam || CREDENTIAL_TYPE;
      if (!issuer || !subject) {
        return sendJson(response, 400, { error: 'invalid_credential_query' });
      }
      if (!xrpl.isValidClassicAddress(issuer) || !xrpl.isValidClassicAddress(subject)) {
        return sendJson(response, 400, { error: 'invalid_account' });
      }
      if (!/^([0-9A-Fa-f]{2}){1,64}$/.test(credentialType)) {
        return sendJson(response, 400, { error: 'invalid_credential_query' });
      }

      const lookup = await withTestnetClient(openTestnetClient, (client) => (
        readCredentialOnLedger(client, { issuer, subject, credentialType })
      ));
      if (lookup.error) return sendJson(response, 502, { error: lookup.error });
      return sendJson(response, 200, {
        network: NETWORK,
        issuer,
        subject,
        credentialType: credentialType.toUpperCase(),
        credential: lookup.value,
      });
    }

    const address = decodePathAddress(networkPath.encodedAddress);
    if (address === null || (
      networkPath.kind === 'account' ? !xrpl.isValidAddress(address) : !xrpl.isValidClassicAddress(address)
    )) {
      return sendJson(response, 400, { error: 'invalid_account' });
    }

    if (networkPath.kind === 'gating') {
      const domainId = url.searchParams.get('domainId');
      const issuer = url.searchParams.get('issuer');
      const credentialType = url.searchParams.get('credentialType');
      const domainParams = [domainId, issuer, credentialType].filter((value) => value != null && value !== '');
      if (domainParams.length > 0 && domainParams.length < 3) {
        return sendJson(response, 400, { error: 'invalid_gating_query' });
      }
      if (domainParams.length === 3) {
        if (!/^[0-9A-Fa-f]{64}$/.test(domainId)
          || !xrpl.isValidClassicAddress(issuer)
          || !/^([0-9A-Fa-f]{2}){1,64}$/.test(credentialType)) {
          return sendJson(response, 400, { error: 'invalid_gating_query' });
        }
      }

      const lookup = await withTestnetClient(openTestnetClient, async (client) => {
        const depositAuthEnabled = await isDepositAuthEnabled(client, address);
        if (domainParams.length === 0) {
          return { depositAuthEnabled };
        }
        const domainGate = await verifyDomainAndCredentialGate(client, {
          domainId,
          account: address,
          issuer,
          credentialType,
        });
        return { depositAuthEnabled, domainGate };
      });
      if (lookup.error) return sendJson(response, 502, { error: lookup.error });
      return sendJson(response, 200, {
        network: NETWORK,
        account: address,
        ...lookup.value,
      });
    }

    if (networkPath.kind === 'expired-escrows') {
      const submitterParam = url.searchParams.get('submitter');
      if (submitterParam && !xrpl.isValidClassicAddress(submitterParam)) {
        return sendJson(response, 400, { error: 'invalid_submitter' });
      }
      const submitter = submitterParam || address;

      const lookup = await withTestnetClient(openTestnetClient, async (client) => {
        const found = await findExpiredEscrows(client, address);
        return {
          ...found,
          expired: found.expired.map((escrow) => ({
            ...escrow,
            cancelTx: buildEscrowCancelTx({
              account: submitter,
              owner: escrow.owner,
              offerSequence: escrow.offerSequence,
            }),
          })),
        };
      });
      if (lookup.error) return sendJson(response, 502, { error: lookup.error });
      return sendJson(response, 200, {
        network: NETWORK,
        submitter,
        ...lookup.value,
      });
    }

    const lookup = await withTestnetClient(openTestnetClient, (client) => (
      client.request({
        command: 'account_info',
        account: address,
        ledger_index: 'validated',
        api_version: 2,
      })
    ));
    if (lookup.error) return sendJson(response, 502, { error: lookup.error });
    return sendJson(response, 200, {
      network: NETWORK,
      account: lookup.value.result.account_data,
      validatedLedger: lookup.value.result.ledger_index,
    });
  }
  const timer = noLlsReconcile.schedule();
  server.once('close', () => clearInterval(timer));
  server.noLlsReconcile = noLlsReconcile;
  return server;
}

module.exports = { createApiServer, authenticate, webauthnConfigFromEnv };
