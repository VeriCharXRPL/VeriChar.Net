'use strict';

/**
 * Donor side of the Charity Portal (Testnet), own-oracle model (Q1). Non-custodial: VeriChar
 * prepares unsigned transactions; the donor's own wallet signs them. VeriChar never signs,
 * never submits, and never holds funds, keys, or the release secret. The compliance_closed
 * doors in compliance.js are unchanged: VeriChar accepts no donation and submits no transaction.
 *
 * VeriChar's own oracle: each need has two release keys, its VENDOR key and its CHARITY key. Each party registers a P-256 public
 * release key for the need (from December 2026 a HYBRID key: P-256 plus an ML-KEM-768 public
 * key, FIPS 203) with a statement signed by its XRPL account (partyKeys.js). Both roles now
 * need that wallet signature (H2): the charity portal's device / vault key is signed by the
 * charity wallet (manual signature or Xaman SignIn memo), never accepted on a session alone,
 * and the donor's browser re-verifies every signature (releaseKit.verifyPartyKeys).
 * Gift start and the charity-half step pass the fail-closed screening gate (screeningGate.js,
 * M4) when one is configured.
 * The release lock is made on the donor's own device (releaseKit.js): the donor's browser
 * makes the PREIMAGE-SHA-256 condition and fulfillment, seals the fulfillment, splits the
 * sealing key 2-of-2, and encrypts share 1 to the need's vendor key and share 2 to its
 * charity key (oracle-rules R10). This API receives only the condition and those sealed,
 * encrypted parts; it checks their public shape and stores them. It never receives a
 * preimage, a fulfillment, a sealing key, or a readable share, and it cannot open the kit.
 *
 * Release (vendor delivers, charity confirms): after the charity's confirmation is recorded
 * (deliveryApi.js), the charity's device re-locks its half to the vendor key and posts it
 * with its wallet's signature (R35). That makes the gift "ready" in the vendor's release
 * queue, and the vendor's own auto-release engine (releaseEngine.js) submits EscrowFinish.
 *
 * Public:
 *   GET  /v1/donor/needs                       open needs, gift tags, the charity's wallet address, and each need's two release keys
 *   POST /v1/donor/needs/:needId/gifts         start a gift { method, account?, condition, sealedEnvelope, oracleShares }
 *   POST /v1/donor/gifts/:requestId/finish     link it once the ledger shows it { txHash? }
 *   GET  /v1/donor/gifts?account=r...          "my gifts": timelines and refund packages
 *   POST /v1/donor/escrows/:escrowId/refund-xaman   Xaman sign request for an EscrowCancel
 *   GET  /v1/custody/needs/:needId/release-keys     the need's vendor and charity release keys and their expected signers
 *   POST /v1/custody/needs/:needId/release-keys     register one { role, publicKeyJwk, publicKey, signature }
 *   GET  /v1/custody/release-kits/:condition   a gift's sealed release kit and release state
 *   POST /v1/custody/release-kits/:condition/charity-half   { half, publicKey, signature } (charity wallet)
 *   GET  /v1/custody/release-queue?vendor=r... the vendor's linked gifts and their release state
 *   POST /v1/custody/needs/:needId/release-keys  { role: 'vendor', publicKeyJwk, keyProtection?, via: 'xaman' }
 *        vendor key from the browser: Xaman signs the key statement as an off-ledger SignIn memo
 *   POST /v1/custody/release-key-requests/:id/finish   { requestSecret } record it once Xaman shows it signed
 *
 * A gift becomes a linked gift only when the validated ledger shows an EscrowCreate that
 * matches the need (its tag, vendor, amount, refund terms) and carries the condition the
 * donor's device registered. Nothing a browser or Xaman reports is trusted on its own.
 */

const { NETWORK, REQUIRE_POST_QUANTUM } = require('./config');
const { accountGateBypassed, gateUnavailable } = require('./accountSecurityEnforcement');
const { xamanReturnUrl, validClientField, wantsMobile, wantsVeriProMobile } = require('./mobileReturn');
const { escrowBelongsToRequest } = require('./donorGiftOwnership');
const { randomUUID, randomBytes, createHash, createHmac, hkdfSync, timingSafeEqual } = require('node:crypto');
const xrpl = require('xrpl');
const records = require('./branchRecords');
const { presentNeed, dropsToXrpString } = require('./charityPortal');
const { maskCharity, protectedApplication, isProtectedCharity, PROTECTED_CHARITY } = require('./charityBio');
const { needArea } = require('./charityArea');
const { clientIp, createSlidingWindow } = require('./securityHeaders');
const { createCheckoutQuoteService, CheckoutQuoteError } = require('./checkoutQuote');
const gifts = require('./donorGifts');
const { canonicalize, checkReleaseKitShape, checkCharityHalfShape, publicJwk, mlKemPublicKeyOf, ROLES, CONDITION_RE, buildReleaseKitBackup, backupFilenameForCondition } = require('./releaseKit');
const { DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS, assertCancelAfterWithinCredentialExpiration } = require('./credentialLifecycle');
const { shipmentCutoffStatus } = require('./deliveryConfirmation');
const { shippingSnapshotOf } = require('./shippingTiers');

const { recordProtocolCounter } = require('./monitoring');
const partyKeys = require('./partyKeys');
const { readDonorGiftEntries, setXamanResumeCookie, verifyXamanResumeCookie, clearXamanResumeCookie, clearGoneXamanResumeCookie } = require('./xamanResumeCookie');
const { verifySignedSignIn, verifySignedMemoBlob, verifySignedTxPayload } = require('./xamanSignIn');
const { startLedgerIndex, LedgerUnavailable, tracksLedgerWait, ledgerWaitEnded, prepareNoLls, judgeNoLastLedger } = require('./escrowLedgerWait');
const { toXrplTime, fromXrplTime } = require('./xrplEpoch');
const { getPreviousApplicationDataKey } = require('./applicationData');

const DONOR_GIFT_SECRET_INFO = 'verichar donor gift secret v1';
// Legacy raw-key gift secrets are accepted until this time (7-day cookies plus margin after deploy).
const DONOR_GIFT_LEGACY_UNTIL_MS = Date.parse('2027-01-31T00:00:00Z');

const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';
const ROUTES = {
  quote: new RegExp(`^/v1/donor/needs/(${UUID})/quote$`, 'i'),
  start: new RegExp(`^/v1/donor/needs/(${UUID})/gifts$`, 'i'),
  finish: new RegExp(`^/v1/donor/gifts/(${UUID})/finish$`, 'i'),
  refundXaman: new RegExp(`^/v1/donor/escrows/(${UUID})/refund-xaman$`, 'i'),
  refundStatus: new RegExp(`^/v1/donor/refund-requests/(${UUID})/status$`, 'i'),
  rollover: new RegExp(`^/v1/donor/gifts/(${UUID})/rollover$`, 'i'),
  releaseKit: /^\/v1\/custody\/release-kits\/([0-9A-Fa-f]{78})$/,
  releaseKitBackup: /^\/v1\/custody\/release-kits\/([0-9A-Fa-f]{78})\/backup$/,
  charityHalf: /^\/v1\/custody\/release-kits\/([0-9A-Fa-f]{78})\/charity-half$/,
  releaseKeys: new RegExp(`^/v1/custody/needs/(${UUID})/release-keys$`, 'i'),
  keyRequestFinish: new RegExp(`^/v1/custody/release-key-requests/(${UUID})/finish$`, 'i'),
};
const START_FIELDS = ['method', 'account', 'condition', 'sealedEnvelope', 'oracleShares', 'client', 'quote'];
const ROLLOVER_FIELDS = ['method', 'account', 'condition', 'newCancelAfter', 'sealedEnvelope', 'oracleShares', 'client'];
const KEY_FIELDS = ['role', 'publicKeyJwk', 'mlKemPublicKey', 'keyProtection', 'publicKey', 'signature'];
const HALF_FIELDS = ['half', 'publicKey', 'signature'];
// From the charity portal (charity wallet sign-in, Bearer session): the charity's device-bound
// or zero-knowledge-vault key is registered and its half posted without the charity handling
// any raw key. H2: the key statement must ALSO carry the charity wallet's signature.
const DEVICE_KEY_FIELDS = ['role', 'publicKeyJwk', 'mlKemPublicKey', 'keyProtection', 'publicKey', 'signature'];
const DEVICE_HALF_FIELDS = ['half'];
// From the vendor page (vendor.html): the vendor's browser makes its release key and Xaman
// signs the key statement (no command line, no raw signature handling).
const XAMAN_KEY_FIELDS = ['role', 'publicKeyJwk', 'mlKemPublicKey', 'keyProtection', 'via', 'client'];
const KEY_REQUEST_TTL_MS = 10 * 60_000;
const KEY_REQUEST_MEMO_TYPE = 'verichar/release-key';
const hasBearer = (request) => /^Bearer\s+\S+/i.test(String(request.headers.authorization || ''));
const TX_HASH_RE = /^[0-9A-Fa-f]{64}$/;
const STARTS_PER_MINUTE = 20;
// A manual transaction can be included until LastLedgerSequence; at 3-5 seconds per
// validated ledger, 250 ledgers is roughly 12-21 minutes, so the hold covers 25 minutes.
const MANUAL_RESERVATION_SECONDS = 25 * 60;
const statementWithoutAddress = ({ address, ...rest }) => rest;

const LABELS = Object.freeze({
  network: 'XRPL Testnet only. Mainnet is disabled. Testnet XRP has no value.',
  custody: 'You give from your own wallet. VeriChar never holds your XRP, your keys, or the release secret.',
  lock: 'Your device makes this gift\'s release lock. Its secret is sealed and split between the vendor and the charity before anything is sent. VeriChar never sees it.',
  how: 'Your gift is locked on the XRP Ledger, payable only to the named vendor. It is paid out only after the vendor proves delivery and the charity confirms it. If not, you can take it back once the refund window opens.',
  tag: 'Every need has its own gift tag (an XRPL destination tag). Your gift carries it, so it can match only this need.',
  tax: 'VeriChar issues no tax receipts. This is not an IRS determination.',
});

function createDonorRoutes({
  sendJson,
  readBody,
  portalStore,
  deliveryStore,
  donorStore,
  resolveCharity,
  ledger,
  shared,
  xamanClient = null,
  now = Date.now,
  donorPortalUrl = 'https://verichar.net/donate',
  vendorPortalUrl = 'https://verichar.net/vendor',
  charityAuth = null,
  // M4: fail-closed screening (screeningGate.js); null = off (Testnet without a database).
  screeningGate = null,
  // Mandatory passcode + 2FA (accountSecurityApi.js): when enforced, browser key registration
  // and the portal charity half need a FULL account session for that role and wallet.
  accountGate = null,
  giftSecretKey = null,
  // M1: on Mainnet every gift must use hybrid ML-KEM-768 + P-256 release keys.
  requirePostQuantum = REQUIRE_POST_QUANTUM,
  checkoutQuote = null,
}) {
  const quotes = checkoutQuote || createCheckoutQuoteService({ now, allowUnconfigured: true });
  const quoteRateLimits = createSlidingWindow({ windowMs: 60_000, now, maxKeys: 10_000 });
  const QUOTES_PER_MINUTE_PER_IP = 30;
  const starts = createSlidingWindow({ windowMs: 60_000, now, maxKeys: 1 });
  /** ML-KEM-768 public key from a request body: { ok, value } (value undefined = classical key). */
  function parseMlKem(body) {
    if (body.mlKemPublicKey === undefined || body.mlKemPublicKey === null) return { ok: true, value: undefined };
    try { return { ok: true, value: mlKemPublicKeyOf(body.mlKemPublicKey) }; } catch { return { ok: false }; }
  }
  const keyUnsigned = (k) => Boolean(k && (k.attestation === 'charity_wallet_session' || (!k.signature && k.attestation !== 'xaman_signin_memo')));
  const keysPostQuantum = (keys) => Boolean(keys && keys.vendor && keys.charity && keys.vendor.mlKemPublicKey && keys.charity.mlKemPublicKey);
  /** Why giving to this need is paused, or null. */
  function pausedReason(keys) {
    if (!keysReady(keys)) return 'release_keys_not_registered';
    if (keyUnsigned(keys.vendor) || keyUnsigned(keys.charity)) return 'release_key_unsigned';
    if (requirePostQuantum && !keysPostQuantum(keys)) return 'release_key_not_post_quantum';
    return null;
  }
  /**
   * H2 follow-up: the charity key must be signed by the charity's CURRENT linked wallet. If the
   * charity re-verified with another wallet after registering its key, giving pauses until a
   * key signed by the new wallet exists (keys are write-once per need, so that is a new need).
   */
  function charityWalletReason(keys, walletAddress) {
    if (!walletAddress) return 'charity_wallet_unavailable';
    if (keys && keys.charity && keys.charity.signerAddress !== walletAddress) return 'charity_wallet_mismatch';
    return null;
  }
  /** fresh: the charity's share release also needs a recent step-up (403 step_up_required). */
  async function accountOk(request, response, role, address, { fresh = false } = {}) {
    if (accountGateBypassed(accountGate)) return true;
    if (!accountGate || typeof accountGate.requireFullSession !== 'function') return gateUnavailable(sendJson, response);
    return Boolean(await accountGate.requireFullSession(request, response, { role, address, fresh }));
  }
  async function screen(response, input) {
    if (!screeningGate) return true;
    const g = await screeningGate.check(input);
    if (g && g.ok) return true;
    sendJson(response, (g && g.status) || 503, {
      error: (g && g.error) || 'screening_unavailable', ...(g && g.datasets ? { datasets: g.datasets } : {}), ...(g && g.list ? { list: g.list } : {}),
    });
    return false;
  }
  const { loadNeed, linkFromLedger, giftsFor, ledgerAllowed, readObjectBody, methodNotAllowed, charityWallet } = shared;

  /** A registered key as anyone may see it (public key, fingerprint, signed statement). */
  const publicKeyView = (k) => (k ? {
    role: k.role, keyId: k.keyId, publicKeyJwk: k.publicKeyJwk, signerAddress: k.signerAddress,
    signerPublicKey: k.signerPublicKey, signature: k.signature, attestation: k.attestation || 'wallet_signature',
    keyProtection: k.keyProtection || 'software', registeredAt: k.registeredAt,
    ...(k.signedBlob ? { signedBlob: k.signedBlob } : {}),
    ...(k.attestation === 'xaman_signin_memo' && k.payloadUuid ? { payloadUuid: k.payloadUuid } : {}),
    ...(k.mlKemPublicKey ? { mlKemPublicKey: k.mlKemPublicKey } : {}),
    postQuantum: Boolean(k.mlKemPublicKey),
    // Additive labels (partyKeys.releaseKeyAlgorithms); the signed statement is unchanged.
    ...partyKeys.releaseKeyAlgorithms(k),
  } : null);

  /**
   * The charity portal's wallet sign-in for this need's charity: a wallet session (an email
   * session can view but never act), the need's own charity, and the wallet that is the
   * charity's linked wallet. Returns the session context, or null after answering.
   */
  async function charityWalletSession(request, response, loaded) {
    if (!charityAuth) { sendJson(response, 501, { error: 'charity_portal_unavailable' }); return null; }
    const ctx = await charityAuth.requireSession(request, response);
    if (!ctx) return null;
    if (ctx.session.authMethod === 'email') { sendJson(response, 403, { error: 'wallet_signature_required' }); return null; }
    if (ctx.session.applicationId !== loaded.need.applicationId) { sendJson(response, 403, { error: 'not_your_need' }); return null; }
    let wallet;
    try { wallet = charityWallet(loaded.charity); } catch { sendJson(response, 409, { error: 'charity_wallet_unavailable' }); return null; }
    if (ctx.session.address !== wallet) { sendJson(response, 403, { error: 'wrong_wallet' }); return null; }
    return ctx;
  }
  const keysReady = (keys) => Boolean(keys && keys.vendor && keys.charity);

  const returnUrl = (params) => {
    const url = new URL(donorPortalUrl);
    for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
    return url.toString();
  };

  /** Need fields a donor sees (public listing data only). */
  function donorNeedView(need, charity, nowMs, protectedCharity = false, bio = null) {
    const view = presentNeed(need, { nowMs });
    const result = {
      id: view.id,
      item: view.item,
      quantity: view.quantity,
      unitPriceXrp: view.unitPriceXrp,
      totalXrp: view.totalXrp,
      totalDrops: view.totalDrops,
      amountUsd: view.amountUsd,
      description: view.description,
      destinationTag: view.destinationTag,
      vendor: view.vendor ? { name: view.vendor.name, address: view.vendor.address } : null,
      claimed: Boolean(view.vendor),
      listingExpiresAt: view.listingExpiresAt,
      cancelAfterDays: view.cancelAfterDays,
      charity,
    };
    if (protectedCharity) {
      delete result.description;
      delete result.postalCode;
      const area = needArea(need, bio);
      result.tradeCategory = view.tradeCategory || 'general_contracting';
      if (area) result.area = area;
    }
    return result;
  }

  async function handleNeeds(response) {
    const nowMs = now();
    const rows = await portalStore.listPublicNeeds({ nowMs });
    const escrows = await deliveryStore.listEscrowsForNeeds(rows.map((r) => r.id));
    const funded = new Set(escrows.filter((e) => e.status === 'funded' || e.status === 'released').map((e) => e.needId));
    const keys = await donorStore.listReleaseKeys(rows.map((r) => r.id));
    return sendJson(response, 200, {
      network: NETWORK,
      giving: {
        xaman: Boolean(xamanClient),
        manual: true,
        available: true,
        releaseLock: 'made_on_donor_device',
        oracleModel: 'vendor_and_charity_keys',
        keyVerification: 'donor_browser_verifies_wallet_signatures',
        shareWrapping: 'hybrid_ml_kem_768_p256_when_both_keys_are_hybrid',
        postQuantumRequired: requirePostQuantum,
      },
      needs: rows.map((row) => {
        const k = keys.get(row.id);
        const walletAddress = row.charity.walletAddress || null;
        return {
          // charity.walletAddress: the donor's browser pins the charity key's signer to it (H2).
          ...donorNeedView(row, maskCharity({ id: row.charity.id, name: row.charity.name, walletAddress }, row.charity.bio), nowMs, isProtectedCharity(row.charity.bio), row.charity.bio),
          funded: funded.has(row.id),
          releaseKeys: { vendor: publicKeyView(k && k.vendor), charity: publicKeyView(k && k.charity) },
          postQuantum: keysPostQuantum(k),
          givingPausedReason: !row.vendorAddress ? 'awaiting_pro_claim' : (pausedReason(k) || charityWalletReason(k, walletAddress)),
        };
      }),
      labels: LABELS,
    });
  }

  /**
   * Read the latest validated on-ledger XLS-70 credential state for a recipient (never pinned
   * to an old creation ledger index, so routine renewal never causes false blocks).
   */
  async function readRecipientCredentialState(address) {
    if (!ledger) return null;
    if (typeof ledger.readRecipientCredential === 'function') {
      const state = await ledger.readRecipientCredential(address);
      if (!state) return null;
      return {
        exists: state.exists !== false,
        accepted: Boolean(state.accepted),
        expiration: state.expiration ?? null,
        closeTime: Number.isInteger(state.closeTime) ? state.closeTime : null,
      };
    }
    if (typeof ledger.readRecipientCredentialExpiration === 'function') {
      const raw = await ledger.readRecipientCredentialExpiration(address);
      if (raw === null || raw === undefined) return null;
      if (typeof raw === 'object') {
        return {
          exists: raw.exists !== false,
          accepted: raw.accepted !== undefined ? Boolean(raw.accepted) : undefined,
          expiration: raw.expiration ?? null,
          closeTime: Number.isInteger(raw.closeTime) ? raw.closeTime : null,
        };
      }
      return { exists: true, accepted: undefined, expiration: raw, closeTime: null };
    }
    return null;
  }

  async function handleQuote(request, response, needId) {
    const ip = clientIp(request);
    if (!quoteRateLimits.hit(ip, QUOTES_PER_MINUTE_PER_IP).allowed) {
      response.setHeader('retry-after', '60');
      return sendJson(response, 429, { error: 'rate_limited' });
    }
    const nowMs = now();
    const loaded = await loadNeed(needId);
    if (!loaded) return sendJson(response, 404, { error: 'need_not_found' });
    if (!loaded.need.vendorAddress) return sendJson(response, 409, { error: 'need_not_claimed' });
    const publicRow = (await portalStore.listPublicNeeds({ nowMs, charityId: loaded.need.applicationId })).find((n) => n.id === needId);
    if (!publicRow) return sendJson(response, 409, { error: 'need_not_open' });
    const signedWallet = await signedAccountAddress(request);
    const donorBinding = signedWallet ? `wallet:${signedWallet}` : '';
    try {
      const quote = await quotes.quoteNeed(loaded.need, nowMs, { donorBinding });
      return sendJson(response, 200, { network: NETWORK, quote });
    } catch (error) {
      if (error instanceof CheckoutQuoteError) {
        return sendJson(response, error.status, { error: error.code });
      }
      return sendJson(response, 503, { error: 'rate_unavailable' });
    }
  }

  async function handleStart(request, response, needId) {
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    if (Object.keys(body).some((k) => !START_FIELDS.includes(k))) return sendJson(response, 400, { error: 'unknown_field' });
    const { method } = body;
    const account = body.account === undefined || body.account === '' ? null : body.account;
    if (!['xaman', 'manual'].includes(method)) return sendJson(response, 400, { error: 'invalid_method' });
    if (!validClientField(body) || (body.client !== undefined && method !== 'xaman')) return sendJson(response, 400, { error: 'invalid_client' });
    if (account !== null && (typeof account !== 'string' || !xrpl.isValidClassicAddress(account))) return sendJson(response, 400, { error: 'invalid_account' });
    if (method === 'xaman' && !xamanClient) return sendJson(response, 503, { error: 'xaman_not_configured' });
    const condition = typeof body.condition === 'string' ? body.condition.toUpperCase() : '';
    if (!CONDITION_RE.test(condition)) return sendJson(response, 400, { error: 'invalid_condition' });
    const nowMs = now();
    const loaded = await loadNeed(needId);
    if (!loaded) return sendJson(response, 404, { error: 'need_not_found' });
    if (!loaded.need.vendorAddress) return sendJson(response, 409, { error: 'need_not_claimed' });
    const keys = await donorStore.getReleaseKeys(needId);
    const paused = pausedReason(keys);
    if (paused) return sendJson(response, 409, { error: paused });
    // H2 follow-up: the charity key's signer must still be the charity's linked wallet (read
    // from the charity's own encrypted application record, not from the request).
    let charityAddress = null;
    try { charityAddress = charityWallet(loaded.charity); } catch { charityAddress = null; }
    const walletProblem = charityWalletReason(keys, charityAddress);
    if (walletProblem) return sendJson(response, 409, { error: walletProblem });
    // Resolve checkout amount: USD-priced needs require a fresh server-signed quote;
    // legacy XRP-stored needs remain compatible when no quote is supplied.
    let resolvedAmountDrops = null;
    let quoteAudit = null;
    const hasUsd = Number.isSafeInteger(loaded.need.amountUsdCents) && loaded.need.amountUsdCents > 0;
    if (body.quote !== undefined && body.quote !== null) {
      const signedWallet = await signedAccountAddress(request);
      const callerWallet = signedWallet || account || '';
      const donorBinding = callerWallet ? `wallet:${callerWallet}` : '';
      const vq = quotes.verifyQuote(body.quote, {
        needId,
        need: loaded.need,
        network: NETWORK,
        amountUsdCents: loaded.need.amountUsdCents,
        donorBinding,
        nowMs,
      });
      if (!vq.ok) return sendJson(response, vq.status, { error: vq.code });
      resolvedAmountDrops = vq.amountDrops;
      quoteAudit = vq.audit;
    } else if (!hasUsd && loaded.need.totalDrops != null) {
      resolvedAmountDrops = String(loaded.need.totalDrops);
    } else {
      return sendJson(response, 400, { error: 'quote_required' });
    }

    // R10: the kit's public shape must name this gift and the need's registered vendor key
    // and charity key. Its secrets cannot be checked here (only those parties can open them),
    // and do not need to be: an escrow whose kit is bad can never be finished, only refunded.
    let kitError;
    try {
      kitError = await checkReleaseKitShape({ sealedEnvelope: body.sealedEnvelope, oracleShares: body.oracleShares }, {
        condition, needId, destination: loaded.need.vendorAddress, destinationTag: loaded.need.destinationTag, amountDrops: resolvedAmountDrops,
      }, keys, { requirePostQuantum });
    } catch {
      kitError = 'release_kit_wrong_gift';
    }
    if (kitError) return sendJson(response, 400, { error: kitError });
    const publicRow = (await portalStore.listPublicNeeds({ nowMs, charityId: loaded.need.applicationId })).find((n) => n.id === needId);
    if (!publicRow) return sendJson(response, 409, { error: 'need_not_open' });
    if (account === loaded.need.vendorAddress) return sendJson(response, 400, { error: 'donor_is_vendor' });
    const live = (await deliveryStore.listEscrowsForNeeds([needId])).some((e) => e.status === 'funded' || e.status === 'released');
    if (live) return sendJson(response, 409, { error: 'need_already_funded' });
    // M4: fresh OFAC / IRS / SAM.gov data and a fresh vendor (OFAC address + SAM.gov name) and
    // donor account re-check, every gift.
    if (!(await screen(response, { vendorAddress: loaded.need.vendorAddress, vendorName: loaded.need.vendorName, donorAccount: account }))) return undefined;
    if (!starts.hit('start', STARTS_PER_MINUTE).allowed) {
      response.setHeader('retry-after', '60');
      return sendJson(response, 429, { error: 'donor_busy' });
    }
    let lastLedgerSequence = null;
    if (method === 'manual') {
      if (!ledgerAllowed(response)) return undefined;
      try {
        lastLedgerSequence = (await ledger.validatedLedgerIndex()) + gifts.MANUAL_LEDGER_WINDOW;
      } catch {
        return sendJson(response, 502, { error: 'testnet_unavailable' });
      }
    }
    const need = loaded.need;
    const nowRipple = toXrplTime(nowMs);
    const cancelAfter = nowRipple + need.cancelAfterDays * 86400;
    // Shipping tier snapshot: the need's tier and resolved cutoff at the moment the donor starts the gift.
    const shipping = shippingSnapshotOf(need);
    const credState = await readRecipientCredentialState(need.vendorAddress);
    if (credState && credState.exists === false) {
      recordProtocolCounter('credential_not_accepted');
      return sendJson(response, 409, { error: 'credential_not_accepted' });
    }
    try {
      assertCancelAfterWithinCredentialExpiration({
        cancelAfter,
        credentialExpiration: credState ? credState.expiration : null,
        credentialAccepted: credState ? credState.accepted : undefined,
        bufferSeconds: DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS,
        nowRipple: credState && Number.isInteger(credState.closeTime) ? credState.closeTime : nowRipple,
        shipmentCutoffSeconds: shipping.shippingCutoffSeconds,
        enforceMinShippableWindow: true,
      });
    } catch (err) {
      if (err.code === 'credential_window_too_short') recordProtocolCounter('credential_window_too_short');
      if (err.code === 'credential_not_accepted') recordProtocolCounter('credential_not_accepted');
      return sendJson(response, 409, {
        error: err.code || 'cancel_after_exceeds_credential_expiration',
        cancelAfter,
        credentialExpiration: credState ? credState.expiration : null,
        maxAllowedCancelAfter: err.maxAllowedCancelAfter ?? null,
        minCancelAfter: err.minCancelAfter ?? null,
        ...(err.remainingSeconds !== undefined ? { remainingSeconds: err.remainingSeconds } : {}),
        ...(err.requiredSeconds !== undefined ? { requiredSeconds: err.requiredSeconds } : {}),
      });
    }
    let startIndex = null;
    if (method === 'xaman') {
      startIndex = await startLedgerIndex(ledger);
      if (startIndex === null) return sendJson(response, 502, { error: 'testnet_unavailable' });
    }
    const holdSeconds = method === 'manual' ? MANUAL_RESERVATION_SECONDS : gifts.RESERVATION_SECONDS;
    const started = await donorStore.startRequest({
      ...(startIndex !== null ? { startLedgerIndex: startIndex } : {}),
      id: randomUUID(),
      needId,
      condition,
      sealedEnvelope: body.sealedEnvelope,
      oracleShares: body.oracleShares,
      destination: need.vendorAddress,
      destinationTag: need.destinationTag,
      amountDrops: resolvedAmountDrops,
      cancelAfter,
      method,
      donorAccount: account,
      lastLedgerSequence,
      expiresAt: nowMs + holdSeconds * 1000,
      shippingTier: shipping.shippingTier,
      shippingCutoffSeconds: shipping.shippingCutoffSeconds,
      ...(quoteAudit || {}),
    }, nowMs);
    if (started.conflict) return sendJson(response, 409, { error: started.conflict });
    const needForTx = { ...need, totalDrops: resolvedAmountDrops };
    const tx = gifts.buildDonorEscrowCreate({ need: needForTx, condition: started.condition, account, nowMs, lastLedgerSequence });
    await deliveryStore.logNeedEvent(needId, 'gift_requested', account || 'donor', 'donor',
      { requestId: started.id, method, destinationTag: need.destinationTag, ...(quoteAudit ? { quoteId: quoteAudit.quoteId, quoteSource: quoteAudit.quoteSource, quoteRateUsdPerXrp: quoteAudit.quoteRateUsdPerXrp } : {}) }, nowMs);
    let reserveCheck = null;
    if (account && ledger && typeof ledger.checkDonorReserve === 'function') {
      try {
        reserveCheck = await ledger.checkDonorReserve({ address: account, escrowAmountDrops: resolvedAmountDrops });
      } catch {
        reserveCheck = null;
      }
    }
    const out = {
      network: NETWORK,
      gift: {
        id: started.id, method, needId, destinationTag: need.destinationTag, heldUntil: heldUntilOf(started), condition: started.condition,
        amountDrops: resolvedAmountDrops,
        ...(quoteAudit ? { quote: { id: quoteAudit.quoteId, rateUsdPerXrp: quoteAudit.quoteRateUsdPerXrp, source: quoteAudit.quoteSource, quotedAt: quoteAudit.quotedAt, expiresAt: quoteAudit.quoteExpiresAt } } : {}),
      },
      releaseKit: { url: `/v1/custody/release-kits/${started.condition}`, backupUrl: `/v1/custody/release-kits/${started.condition}/backup`, keys: { vendor: keys.vendor.keyId, charity: keys.charity.keyId } },
      unsignedTx: tx,
      ...(reserveCheck ? { reserveCheck } : {}),
      labels: LABELS,
    };
    if (method === 'xaman') {
      try {
        const created = await xamanClient.createPayload(gifts.xamanTxPayloadBody(tx, {
          returnUrl: xamanReturnUrl(body, 'gift', started.id, returnUrl({ gift: started.id })),
          instruction: `Give ${need.quantity} × ${need.item} (XRPL Testnet). Locked for ${need.vendorName}, gift tag ${need.destinationTag}. Paid out only on confirmed delivery, or returned to you after the refund window.`.slice(0, 280),
          kind: 'donor_escrow_create',
        }));
        await donorStore.setPayload(started.id, created.uuid);
        out.xaman = { signUrl: created.signUrl, qrUrl: created.qrUrl, websocketUrl: created.websocketUrl };
      } catch {
        if (typeof donorStore.releaseReservation === 'function') await donorStore.releaseReservation(started.id, now());
        return sendJson(response, 503, { error: 'xaman_unavailable' });
      }
    }
    return sendJson(response, 201, issueGiftProof(request, response, out, started, body));
  }

  // Derive a separate secret for each gift from a server-only key. It survives restarts
  // and is returned only to the caller that started the gift (web: HttpOnly resume cookie).
  const giftKey = Buffer.isBuffer(giftSecretKey) ? giftSecretKey : randomBytes(32);
  const hashGiftSecret = (v) => createHash('sha256').update(v).digest();
  // New gift secrets use an HKDF-SHA-256 subkey labeled "verichar donor gift secret v1".
  // Verification also accepts the previous key's subkey, and, until the transition window ends,
  // secrets made with the raw key before this change, so live 7-day resume cookies keep working.
  const giftMessage = (rec) => ['verichar/donor-gift', String(rec.id).toLowerCase(), rec.condition].join('/');
  const giftSubkey = (master) => Buffer.from(hkdfSync('sha256', master, Buffer.alloc(0), DONOR_GIFT_SECRET_INFO, 32));
  function previousGiftMaster() {
    if (!Buffer.isBuffer(giftSecretKey)) return null;
    return getPreviousApplicationDataKey(undefined, giftSecretKey);
  }
  function giftSecret(rec) {
    return createHmac('sha256', giftSubkey(giftKey)).update(giftMessage(rec)).digest('hex');
  }
  function acceptedGiftSecrets(rec) {
    const out = [giftSecret(rec)];
    const previous = previousGiftMaster();
    if (previous) out.push(createHmac('sha256', giftSubkey(previous)).update(giftMessage(rec)).digest('hex'));
    if (now() < DONOR_GIFT_LEGACY_UNTIL_MS) {
      out.push(createHmac('sha256', giftKey).update(giftMessage(rec)).digest('hex'));
      if (previous) out.push(createHmac('sha256', previous).update(giftMessage(rec)).digest('hex'));
    }
    return out;
  }
  function giftSecretMatches(given, rec) {
    if (typeof given !== 'string' || !/^[0-9a-f]{64}$/.test(given)) return false;
    const givenHash = hashGiftSecret(given);
    let matched = false;
    for (const candidate of acceptedGiftSecrets(rec)) {
      if (timingSafeEqual(givenHash, hashGiftSecret(candidate))) matched = true;
    }
    return matched;
  }
  function issueGiftProof(request, response, out, started, body = {}) {
    const secret = giftSecret(started);
    out.requestSecret = secret;
    if (!wantsMobile(body) && !wantsVeriProMobile(body)) {
      // Keep the proof longer than the reservation: a signed gift can still be linked afterwards.
      const until = now() + 7 * 24 * 60 * 60 * 1000;
      setXamanResumeCookie(request, response, 'donorGift', started.id, hashGiftSecret(secret), until, { nowMs: now() });
    }
    return out;
  }
  async function signedAccountAddress(request) {
    return accountGate && typeof accountGate.signedAccount === 'function' ? accountGate.signedAccount(request) : null;
  }
  function giftCookieMatches(request, rec) {
    let matched = false;
    for (const candidate of acceptedGiftSecrets(rec)) {
      if (verifyXamanResumeCookie(request, 'donorGift', rec.id, hashGiftSecret(candidate))) matched = true;
    }
    return matched;
  }
  async function ownsGift(request, rec, body) {
    if (body.requestSecret !== undefined) {
      return giftSecretMatches(body.requestSecret, rec);
    }
    if (giftCookieMatches(request, rec)) return true;
    if (rec.donorAccount) {
      const address = await signedAccountAddress(request);
      return Boolean(address && address === rec.donorAccount);
    }
    return false;
  }

  function signedPendingHold(rec) {
    return Boolean(rec && rec.method === 'xaman' && (rec.noLlsPending === true || Number.isInteger(rec.lastLedgerSequence)) && Number.isInteger(rec.cancelAfter));
  }

  function heldUntilOf(rec) {
    if (signedPendingHold(rec)) {
      return new Date(fromXrplTime(rec.cancelAfter)).toISOString();
    }
    return rec.expiresAt;
  }

  async function releaseIfSupported(id) {
    if (typeof donorStore.releaseReservation === 'function') await donorStore.releaseReservation(id, now());
  }

  /** M-2: a signed Xaman EscrowCreate the ledger never validated (escrowLedgerWait.js). Manual hashes are not changed here. */
  async function droppedAfterLastLedger(reqRecord, found) {
    return ledgerWaitEnded({ ledger, donorStore }, reqRecord, found);
  }

  /** The EscrowCreate hash for a request: from Xaman's signed payload, or the donor. */
  async function txHashFor(reqRecord, body) {
    if (body.txHash !== undefined) {
      if (reqRecord.method === 'xaman') return { error: 'xaman_tx_hash_not_allowed', status: 400 };
      if (typeof body.txHash !== 'string' || !TX_HASH_RE.test(body.txHash)) return { error: 'invalid_tx_hash', status: 400 };
      return { hash: body.txHash.toUpperCase() };
    }
    if (reqRecord.method !== 'xaman' || !reqRecord.payloadUuid || !xamanClient) return { error: 'tx_hash_required', status: 400 };
    let payload;
    try {
      payload = await xamanClient.getPayload(reqRecord.payloadUuid);
    } catch {
      return { error: 'xaman_unavailable', status: 503 };
    }
    return verifySignedTxPayload(payload, {
      payloadUuid: reqRecord.payloadUuid,
      txType: 'EscrowCreate',
      expectedAccount: reqRecord.donorAccount || null,
      expiresAtMs: Date.parse(reqRecord.expiresAt),
      nowMs: now(),
    });
  }

  /**
   * The owner returns to a prepared gift from another tab, browser or device.
   * Returns the same reservation, condition, amount and transaction; creates nothing.
   */
  async function handleResume(request, response) {
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    if (Object.keys(body).some((k) => k !== 'needId' && k !== 'giftId')) return sendJson(response, 400, { error: 'unknown_field' });
    const uuid = new RegExp('^' + UUID + '$', 'i');
    for (const k of ['needId', 'giftId']) {
      if (body[k] !== undefined && (typeof body[k] !== 'string' || !uuid.test(body[k]))) return sendJson(response, 400, { error: 'unknown_field' });
    }
    const nowMs = now();
    const address = await signedAccountAddress(request);
    const active = (r) => r.status === 'started' && (r.xamanHold === true || r.noLlsPending === true || Date.parse(r.expiresAt) > nowMs);
    const owned = (r) => Boolean((address && r.donorAccount === address) || giftCookieMatches(request, r));

    let rec = null;
    const candidates = new Map();
    if (body.giftId) {
      const r = await donorStore.getRequest(body.giftId.toLowerCase());
      if (!r || !owned(r)) return sendJson(response, 404, { error: 'gift_not_found' });
      rec = r;
    } else {
      if (address) for (const r of await listRequests(address)) if (owned(r)) candidates.set(r.id, r);
      for (const entry of readDonorGiftEntries(request)) {
        if (candidates.has(entry.id)) continue;
        const r = await donorStore.getRequest(entry.id);
        if (r && owned(r)) candidates.set(r.id, r);
      }
      const mine = [...candidates.values()]
        .filter((r) => r.status === 'started' && (!body.needId || r.needId === body.needId.toLowerCase()))
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
      rec = mine.find(active) || null;
    }
    const matches = (e, r) => escrowBelongsToRequest(e, r)
      && e.amount != null && String(e.amount) === String(r.amountDrops);
    const ledgerLists = new Map();
    let ledgerChecked = false;
    // The hold may end after the donor signed. Recover an escrow already on the ledger;
    // an unsigned expired gift releases the need as before.
    if (!rec && !body.giftId && ledger && typeof ledger.listEscrowsTo === 'function') {
      const past = [...candidates.values()]
        .filter((r) => r.status === 'started' && !active(r)
          && (!body.needId || r.needId === body.needId.toLowerCase())
          && r.cancelAfter != null && Number.isInteger(Number(r.cancelAfter))
          && fromXrplTime(Number(r.cancelAfter)) > nowMs)
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
      for (const old of past) {
        const oldNeed = await loadNeed(old.needId);
        if (!oldNeed || oldNeed.need.vendorAddress !== old.destination) continue;
        const linkedEscrows = await deliveryStore.listEscrowsForNeeds([old.needId]);
        if (linkedEscrows.some((e) => escrowBelongsToRequest(e, old)
          || ((e.status === 'funded' || e.status === 'released') && !old.rolledOverFromEscrowId))) continue;
        if (old.method === 'xaman' && !old.payloadUuid) continue;
        const byOwner = Boolean(old.donorAccount && typeof ledger.listEscrowsOwnedBy === 'function');
        const key = byOwner ? 'owner:' + old.donorAccount : old.destination;
        if (!ledgerLists.has(key)) {
          if (!ledgerChecked) {
            if (!ledgerAllowed(response)) return undefined;
            ledgerChecked = true;
          }
          try {
            const list = byOwner ? await ledger.listEscrowsOwnedBy(old.donorAccount) : await ledger.listEscrowsTo(old.destination);
            ledgerLists.set(key, list || []);
          } catch {
            return sendJson(response, 502, { error: 'testnet_unavailable' });
          }
        }
        const match = ledgerLists.get(key).find((e) => matches(e, old) && e.createTxHash);
        if (match) {
          rec = old;
          ledgerLists.set(old.destination, [match]);
          break;
        }
      }
    }
    if (!rec) return sendJson(response, 200, { network: NETWORK, gift: null });

    const linkedView = (e) => ({
      network: NETWORK,
      state: 'linked',
      gift: { id: rec.id, needId: rec.needId, createTxHash: e.createTxHash || null, createTxUrl: gifts.explorerTx(e.createTxHash) },
      escrow: { owner: e.owner || rec.donorAccount },
    });
    const loaded = await loadNeed(rec.needId);
    if (!loaded) return sendJson(response, 404, { error: 'need_not_found' });
    const title = `${loaded.need.quantity} × ${loaded.need.item}`;
    const existing = (await deliveryStore.listEscrowsForNeeds([rec.needId]))
      .find((e) => escrowBelongsToRequest(e, rec));
    if (rec.status === 'linked' || existing) {
      const e = existing || (rec.escrowId ? await deliveryStore.getEscrow(rec.escrowId) : null);
      return sendJson(response, 200, { ...linkedView(e || rec), title });
    }
    if (rec.status !== 'started') return sendJson(response, 404, { error: 'gift_not_found' });
    if (!ledgerChecked && !ledgerAllowed(response)) return undefined;

    let landedTxHash = null;
    try {
      if (ledger && typeof ledger.listEscrowsTo === 'function') {
        const list = ledgerLists.has(rec.destination) ? ledgerLists.get(rec.destination) : await ledger.listEscrowsTo(rec.destination);
        const match = (list || []).find((e) => matches(e, rec));
        if (match && match.createTxHash) landedTxHash = String(match.createTxHash).toUpperCase();
      }
    } catch {
      return sendJson(response, 502, { error: 'testnet_unavailable' });
    }

    const tx = gifts.buildDonorEscrowCreate({
      need: { ...loaded.need, vendorAddress: rec.destination, destinationTag: Number(rec.destinationTag), totalDrops: rec.amountDrops },
      condition: rec.condition,
      account: rec.donorAccount || null,
      nowMs,
      lastLedgerSequence: rec.method === 'manual' ? rec.lastLedgerSequence : null,
    });
    tx.CancelAfter = Number(rec.cancelAfter);
    if (rec.rolledOverFromEscrowId) {
      const original = await deliveryStore.getEscrow(rec.rolledOverFromEscrowId);
      if (!original) return sendJson(response, 404, { error: 'escrow_not_found' });
      tx.Memos.push(gifts.buildRolloverMemo({
        rolledOverFromEscrowId: original.id,
        previousCancelAfter: original.cancelAfter,
        newCancelAfter: Number(rec.cancelAfter),
        originalOwner: original.owner,
        originalSequence: Number(original.sequence),
      }));
    }
    let xaman = null;
    let autoFinish = Boolean(landedTxHash);
    if (rec.method === 'xaman') {
      if (!rec.payloadUuid) return sendJson(response, 503, { error: 'xaman_unavailable' });
      const uuidPayload = rec.payloadUuid;
      xaman = {
        signUrl: `https://xumm.app/sign/${uuidPayload}`,
        qrUrl: `https://xumm.app/sign/${uuidPayload}_q.png`,
        websocketUrl: `wss://xumm.app/sign/${uuidPayload}`,
      };
      autoFinish = true;
    }
    const keys = await donorStore.getReleaseKeys(rec.needId);
    const kit = await donorStore.getReleaseKit(rec.condition);
    response.setHeader('cache-control', 'no-store');
    return sendJson(response, 200, {
      network: NETWORK,
      state: 'started',
      title,
      vendorName: loaded.need.vendorName || '',
      gift: {
        id: rec.id, method: rec.method, needId: rec.needId, destinationTag: Number(rec.destinationTag),
        heldUntil: heldUntilOf(rec), condition: rec.condition, amountDrops: String(rec.amountDrops),
        amountXrp: dropsToXrpString(rec.amountDrops), account: rec.donorAccount || null,
      },
      releaseKit: {
        url: `/v1/custody/release-kits/${rec.condition}`,
        keys: { vendor: keys && keys.vendor ? keys.vendor.keyId : '', charity: keys && keys.charity ? keys.charity.keyId : '' },
      },
      kitBackup: kit ? buildReleaseKitBackup(kit, { network: NETWORK, exportedAt: new Date(nowMs).toISOString() }) : null,
      unsignedTx: landedTxHash ? null : tx,
      ...(landedTxHash ? { landedTxHash } : {}),
      ...(xaman ? { xaman } : {}),
      autoFinish,
      expired: !active(rec),
    });
  }

  async function handleFinish(request, response, requestId) {
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    if (Object.keys(body).some((k) => k !== 'txHash' && k !== 'requestSecret')) return sendJson(response, 400, { error: 'unknown_field' });
    let reqRecord = await donorStore.getRequest(requestId);
    if (!reqRecord) return sendJson(response, 404, { error: 'gift_not_found' });
    if (!(await ownsGift(request, reqRecord, body))) return sendJson(response, 404, { error: 'gift_not_found' });
    const endGiftCookie = () => clearXamanResumeCookie(request, response, 'donorGift', reqRecord.id);
    if (reqRecord.status === 'linked') {
      endGiftCookie();
      return sendJson(response, 200, { network: NETWORK, state: 'linked', gift: { id: reqRecord.id, escrowId: reqRecord.escrowId, createTxHash: reqRecord.createTxHash, createTxUrl: gifts.explorerTx(reqRecord.createTxHash) } });
    }
    let found = await txHashFor(reqRecord, body);
    if (found.error && reqRecord.noLlsPending && reqRecord.signedTxHash && (found.error === 'xaman_unavailable' || found.error === 'xaman_payload_mismatch')) {
      found = { hash: reqRecord.signedTxHash };
    }
    if (found.error) return sendJson(response, found.status, { error: found.error });
    if (reqRecord.method === 'xaman' && Number.isInteger(found.lastLedgerSequence) && typeof donorStore.recordSignedLls === 'function') {
      const saved = await donorStore.recordSignedLls(reqRecord.id, { hash: found.hash || null, lastLedgerSequence: found.lastLedgerSequence });
      if (saved) reqRecord = saved;
    }
    if (found.state === 'wrong_network') {
      await releaseIfSupported(reqRecord.id);
      endGiftCookie();
      return sendJson(response, 409, { error: 'wrong_network', expected: NETWORK, actual: found.dispatchedNetwork });
    }
    if (found.state === 'wrong_account') {
      await releaseIfSupported(reqRecord.id);
      endGiftCookie();
      return sendJson(response, 409, { error: 'wrong_wallet' });
    }
    if (found.state === 'tx_failed') {
      await releaseIfSupported(reqRecord.id);
      endGiftCookie();
      return sendJson(response, 409, { error: 'escrow_tx_failed', txResult: found.txResult, ...(found.hash ? { createTxUrl: gifts.explorerTx(found.hash) } : {}) });
    }
    if (found.state === 'declined' || found.state === 'expired') {
      if (reqRecord.noLlsPending) {
        found = { state: 'waiting_for_ledger', payloadResolved: true };
      } else {
        await releaseIfSupported(reqRecord.id);
        endGiftCookie();
        return sendJson(response, 202, { network: NETWORK, state: found.state, heldUntil: heldUntilOf(reqRecord) });
      }
    }
    if (found.state === 'waiting_for_ledger' && found.payloadResolved === true && tracksLedgerWait(reqRecord, found)) {
      if (!ledgerAllowed(response)) return undefined;
      let dropped;
      try {
        dropped = await droppedAfterLastLedger(reqRecord, found);
      } catch (error) {
        if (!(error instanceof LedgerUnavailable)) throw error;
        return sendJson(response, 502, { error: 'testnet_unavailable' });
      }
      if (dropped) {
        await releaseIfSupported(reqRecord.id);
        endGiftCookie();
        return sendJson(response, 409, { error: 'escrow_tx_failed', txResult: dropped });
      }
    }
    if (found.state) {
      let facts = null;
      try {
        facts = await prepareNoLls({ donorStore }, reqRecord, found);
      } catch (error) {
        if (!(error instanceof LedgerUnavailable)) throw error;
        return sendJson(response, 502, { error: 'testnet_unavailable' });
      }
      if (facts && found.state === 'waiting_for_ledger' && found.payloadResolved === true) {
        if (!ledgerAllowed(response)) return undefined;
        let judged;
        try {
          judged = await judgeNoLastLedger(ledger, facts);
        } catch (error) {
          if (!(error instanceof LedgerUnavailable)) throw error;
          return sendJson(response, 502, { error: 'testnet_unavailable' });
        }
        if (judged.kind === 'failed') {
          await releaseIfSupported(reqRecord.id);
          endGiftCookie();
          return sendJson(response, 409, { error: 'escrow_tx_failed', txResult: judged.result, createTxUrl: gifts.explorerTx(facts.hash) });
        }
        if (judged.kind === 'landed') {
          found = { hash: facts.hash };
        }
      }
      if (found.state) return sendJson(response, 202, { network: NETWORK, state: found.state, heldUntil: heldUntilOf(reqRecord), signedPendingHold: signedPendingHold(reqRecord), ...(typeof found.payloadResolved === 'boolean' ? { payloadResolved: found.payloadResolved } : {}) });
    }
    if (!ledgerAllowed(response)) return undefined;
    let created;
    try {
      if (typeof ledger.inspectEscrowCreateTx === 'function') {
        const inspected = await ledger.inspectEscrowCreateTx(found.hash);
        if (inspected.status === 'failed') {
          const original = reqRecord.rolledOverFromEscrowId ? await deliveryStore.getEscrow(reqRecord.rolledOverFromEscrowId) : null;
          const originalKnown = !reqRecord.rolledOverFromEscrowId || Boolean(original && original.owner);
          if (originalKnown && escrowBelongsToRequest(inspected, reqRecord, { originalOwner: original && original.owner })) {
            await releaseIfSupported(reqRecord.id);
            endGiftCookie();
          }
          return sendJson(response, 409, { error: 'escrow_tx_failed', txResult: inspected.result, createTxUrl: gifts.explorerTx(found.hash) });
        }
        if (inspected.status === 'not_escrow_create') {
          return sendJson(response, 409, { error: 'not_escrow_create', createTxUrl: gifts.explorerTx(found.hash) });
        }
        created = inspected.status === 'ok' ? inspected : null;
      } else {
        created = await ledger.readEscrowCreateTx(found.hash);
      }
    } catch {
      return sendJson(response, 502, { error: 'testnet_unavailable' });
    }
    // Not validated yet: the browser asks again shortly.
    if (!created) {
      let dropped;
      try {
        const facts = await prepareNoLls({ donorStore }, reqRecord, found);
        if (facts) {
          const judged = await judgeNoLastLedger(ledger, facts);
          if (judged.kind === 'landed') {
            created = judged.inspected;
          } else if (judged.kind === 'failed') {
            dropped = judged.result;
          }
        } else {
          dropped = await droppedAfterLastLedger(reqRecord, found);
        }
      } catch (error) {
        if (!(error instanceof LedgerUnavailable)) throw error;
        return sendJson(response, 502, { error: 'testnet_unavailable' });
      }
      if (!created && dropped) {
        await releaseIfSupported(reqRecord.id);
        endGiftCookie();
        return sendJson(response, 409, { error: 'escrow_tx_failed', txResult: dropped, ...(found.hash ? { createTxUrl: gifts.explorerTx(found.hash) } : {}) });
      }
      if (!created) return sendJson(response, 202, { network: NETWORK, state: 'waiting_for_ledger', heldUntil: heldUntilOf(reqRecord), signedPendingHold: signedPendingHold(reqRecord), payloadResolved: true });
    }
    // Signed by another wallet: release only if this is still this request's own transaction.
    async function rejectWrongOwner(extra) {
      if (escrowBelongsToRequest(created, reqRecord, { checkOwner: false })) {
        await releaseIfSupported(reqRecord.id);
        endGiftCookie();
      }
      return sendJson(response, 409, { error: 'donor_account_mismatch', ...extra });
    }
    if (reqRecord.donorAccount && created.owner !== reqRecord.donorAccount) {
      return rejectWrongOwner({ createTxUrl: gifts.explorerTx(found.hash) });
    }
    let originalEscrow = null;
    if (reqRecord.rolledOverFromEscrowId) {
      originalEscrow = await deliveryStore.getEscrow(reqRecord.rolledOverFromEscrowId);
      if (!originalEscrow) return sendJson(response, 404, { error: 'escrow_not_found' });
      if (created.owner !== originalEscrow.owner) return rejectWrongOwner({});
    }
    if (created.amount != null && reqRecord.amountDrops != null && String(created.amount) !== String(reqRecord.amountDrops)) {
      return sendJson(response, 409, { error: 'escrow_amount_mismatch', createTxUrl: gifts.explorerTx(found.hash) });
    }
    const loaded = await loadNeed(reqRecord.needId);
    if (!loaded) return sendJson(response, 404, { error: 'need_not_found' });
    const linked = await linkFromLedger(loaded, created.owner, created.sequence, {
      condition: reqRecord.condition,
      amountDrops: reqRecord.amountDrops,
      giftRequest: reqRecord,
      originalOwner: originalEscrow ? originalEscrow.owner : null,
      ...(originalEscrow ? { minCancelAfter: originalEscrow.cancelAfter } : {}),
      // The escrow keeps the shipping snapshot taken when this gift (or rollover) was started.
      shipping: reqRecord.shippingTier && Number.isInteger(reqRecord.shippingCutoffSeconds)
        ? { shippingTier: reqRecord.shippingTier, shippingCutoffSeconds: reqRecord.shippingCutoffSeconds }
        : shippingSnapshotOf(loaded.need),
    });
    if (linked.status !== 201) {
      if (linked.body && linked.body.error === 'escrow_cancel_after_passed' && linked.releaseReservation) {
        await releaseIfSupported(reqRecord.id);
        endGiftCookie();
      }
      // escrow_not_found: already finished or cancelled, or the hash is not this gift.
      return sendJson(response, linked.status, { ...linked.body, createTxUrl: gifts.explorerTx(found.hash) });
    }
    const linkedNowMs = now();
    await donorStore.markLinked(reqRecord.id, { escrowId: linked.escrow.id, createTxHash: linked.escrow.createTxHash, donorAccount: created.owner }, linkedNowMs);
    if (reqRecord.rolledOverFromEscrowId) {
      await deliveryStore.logNeedEvent(reqRecord.needId, 'escrow_superseded_by_rollover', created.owner || 'donor', 'donor', {
        supersededEscrowId: reqRecord.rolledOverFromEscrowId,
        replacementEscrowId: linked.escrow.id,
        replacementGiftId: reqRecord.id,
      }, linkedNowMs);
    }
    endGiftCookie();
    return sendJson(response, 201, {
      network: NETWORK,
      state: 'linked',
      gift: { id: reqRecord.id, escrowId: linked.escrow.id, createTxHash: linked.escrow.createTxHash, createTxUrl: gifts.explorerTx(linked.escrow.createTxHash) },
      escrow: linked.body.escrow,
    });
  }

  /** All of a donor address's gift requests (listRequestsByAccount stops at the newest 100). */
  async function listRequests(account) {
    if (typeof donorStore.listAllRequestsByAccount === 'function') return donorStore.listAllRequestsByAccount(account);
    return donorStore.listRequestsByAccount(account);
  }

  /** GET /v1/donor/gifts/records(.csv): bookkeeping records of the signed-in donor's linked wallet only. */
  async function handleGiftRecords(request, response, url) {
    if (!accountGate || typeof accountGate.requireDonorRecordsSession !== 'function') {
      return sendJson(response, 401, { error: 'account_session_required' });
    }
    const ctx = await accountGate.requireDonorRecordsSession(request, response);
    if (!ctx) return undefined;
    if (ctx.account.role !== 'donor') return sendJson(response, 403, { error: 'account_mismatch' });
    const linked = ctx.account.address;
    if (typeof linked !== 'string' || !xrpl.isValidClassicAddress(linked)) return sendJson(response, 403, { error: 'wallet_link_required' });
    const requested = url.searchParams.getAll('account');
    if (requested.length > 1) return sendJson(response, 400, { error: 'duplicate_query_parameter', field: 'account' });
    if (requested.length === 1) {
      if (!xrpl.isValidClassicAddress(requested[0])) return sendJson(response, 400, { error: 'invalid_account' });
      if (requested[0] !== linked) return sendJson(response, 403, { error: 'account_mismatch' });
    }
    const account = linked;
    try {
      const params = new URLSearchParams(url.searchParams);
      params.delete('account');
      const q = records.parseRecordsQuery(params, { scope: 'donor', forceCsv: url.pathname === '/v1/donor/gifts/records.csv' });
      const report = await records.donorGiftRecords({
        portalStore, deliveryStore, resolveCharity, account, query: q, network: NETWORK, nowMs: now(),
      });
      if (q.format === 'csv') {
        return records.sendCsv(response, records.donorGiftRecordsCsv(report),
          'verichar-donor-gifts-' + (q.year === null ? 'all' : q.year) + '.csv');
      }
      return sendJson(response, 200, report);
    } catch (error) {
      if (error instanceof records.EarningsError) return sendJson(response, error.status, { error: error.code, field: error.field });
      throw error;
    }
  }

  async function handleMyGifts(response, account, request) {
    if (typeof account !== 'string' || !xrpl.isValidClassicAddress(account)) return sendJson(response, 400, { error: 'invalid_account' });
    const nowMs = now();
    // Every gift from this address: the capped listing (200) would present a partial history as complete.
    const listOwned = deliveryStore.listAllEscrowsByOwner || deliveryStore.listEscrowsByOwner;
    const escrows = await listOwned.call(deliveryStore, account);
    const needIds = [...new Set(escrows.map((e) => e.needId))];
    const needs = (await Promise.all(needIds.map((id) => portalStore.getNeed(id)))).filter(Boolean);
    const byNeed = await giftsFor(needs, nowMs, { includeRelease: false, includeTransit: true });
    const out = [];
    for (const need of needs) {
      const charity = await resolveCharity(need.applicationId);
      for (const g of byNeed.get(need.id) || []) {
        if (g.escrow.owner !== account) continue;
        out.push({
          need: donorNeedView(need, protectedApplication(charity)
              ? { name: PROTECTED_CHARITY }
              : { id: need.applicationId, name: (charity && charity.public_name) || '' }, nowMs, !charity || protectedApplication(charity), charity && (charity.public_bio || charity.bio)),
          escrow: g.view.escrow,
          proofStatus: g.proof ? g.proof.status : null,
          shippingTier: g.view.shippingTier,
          shippingCutoffSeconds: g.view.shippingCutoffSeconds,
          shipmentStatus: g.view.shipmentStatus,
          delay: g.view.delay,
          rolloverPrompt: g.view.rolloverPrompt,
          timeline: g.view.timeline,
          refund: gifts.refundPackage(g.escrow, nowMs),
        });
      }
    }
    out.sort((a, b) => Date.parse(b.escrow.linkedAt || 0) - Date.parse(a.escrow.linkedAt || 0));
    const signedAddress = request ? await signedAccountAddress(request) : null;
    const pending = (await listRequests(account))
      .filter((r) => r.status === 'started' && (r.xamanHold === true || r.noLlsPending === true || Date.parse(r.expiresAt) > nowMs))
      .map((r) => {
        const owned = (signedAddress && signedAddress === account && r.donorAccount === signedAddress)
          || (request && giftCookieMatches(request, r));
        return { ...(owned ? { id: r.id } : {}), needId: r.needId, method: r.method, heldUntil: heldUntilOf(r) };
      });
    return sendJson(response, 200, { network: NETWORK, account, gifts: out, pending, labels: LABELS });
  }

  async function handleRefundXaman(request, response, escrowId) {
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    if (!xamanClient) return sendJson(response, 503, { error: 'xaman_not_configured' });
    const escrow = await deliveryStore.getEscrow(escrowId);
    if (!escrow) return sendJson(response, 404, { error: 'escrow_not_found' });
    const pkg = gifts.refundPackage(escrow, now());
    if (!pkg.available) return sendJson(response, 409, { error: escrow.status === 'funded' ? 'refund_window_not_open' : 'gift_closed', refundWindowOpensAt: pkg.refund_window_opens_at });
    if (!starts.hit('start', STARTS_PER_MINUTE).allowed) {
      response.setHeader('retry-after', '60');
      return sendJson(response, 429, { error: 'donor_busy' });
    }
    try {
      const created = await xamanClient.createPayload(gifts.xamanTxPayloadBody(pkg.unsigned_escrow_cancel, {
        returnUrl: returnUrl({ account: escrow.owner }),
        instruction: 'Return this gift to your own wallet (XRPL Testnet). The refund window is open.',
        kind: 'donor_escrow_cancel',
      }));
      // Keep the payload UUID so the page can ask this server what Xaman says (migration 047).
      const requestId = randomUUID();
      const nowMs = now();
      await donorStore.createRefundXamanRequest({
        id: requestId, escrowId: escrow.id, payloadUuid: String(created.uuid || '').toLowerCase(),
        createdAtMs: nowMs, expiresAtMs: nowMs + gifts.XAMAN_EXPIRE_MINUTES * 60_000,
      });
      return sendJson(response, 201, { network: NETWORK, requestId, escrowId: escrow.id, xaman: { signUrl: created.signUrl, qrUrl: created.qrUrl, websocketUrl: created.websocketUrl } });
    } catch {
      return sendJson(response, 503, { error: 'xaman_unavailable' });
    }
  }

  /**
   * POST /v1/donor/refund-requests/:id/status: what Xaman says about a refund request, read
   * by this server with its own API secret (payload GET). The page never decides from the
   * WebSocket. When Xaman shows it signed, the ledger is checked here too, so the gift
   * shows as returned without a separate step.
   */
  async function handleRefundStatus(request, response, requestId) {
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    if (Object.keys(body).length) return sendJson(response, 400, { error: 'unknown_field' });
    const rec = await donorStore.getRefundXamanRequest(requestId);
    if (!rec) return sendJson(response, 410, { error: 'signature_request_expired' });
    const escrow = await deliveryStore.getEscrow(rec.escrowId);
    if (!escrow) return sendJson(response, 404, { error: 'escrow_not_found' });
    const escrowView = () => ({ escrowId: escrow.id, escrowStatus: escrow.status });
    if (escrow.status !== 'funded') return sendJson(response, 200, { network: NETWORK, state: escrow.status, ...escrowView() });
    if (!xamanClient) return sendJson(response, 503, { error: 'xaman_not_configured' });
    let payload;
    try {
      payload = await xamanClient.getPayload(rec.payloadUuid);
    } catch {
      return sendJson(response, 503, { error: 'xaman_unavailable' });
    }
    const found = verifySignedTxPayload(payload, {
      payloadUuid: rec.payloadUuid,
      txType: 'EscrowCancel',
      expectedAccount: escrow.owner,
      expiresAtMs: rec.expiresAtMs,
      nowMs: now(),
    });
    if (found.error) return sendJson(response, found.status, { error: found.error });
    if (found.state === 'declined') return sendJson(response, 409, { error: 'signature_declined', ...escrowView() });
    if (found.state === 'expired') return sendJson(response, 410, { error: 'signature_request_expired', ...escrowView() });
    if (found.state === 'wrong_network') return sendJson(response, 409, { error: 'wrong_network', expected: NETWORK, actual: found.dispatchedNetwork });
    if (found.state === 'wrong_account') return sendJson(response, 409, { error: 'wrong_wallet', expected: escrow.owner });
    if (found.state === 'tx_failed') return sendJson(response, 409, { error: 'escrow_tx_failed', txResult: found.txResult });
    if (found.state === 'waiting_for_signature') {
      if (now() >= rec.expiresAtMs && found.payloadResolved !== true) return sendJson(response, 410, { error: 'signature_request_expired', ...escrowView() });
      return sendJson(response, 202, { network: NETWORK, state: 'waiting_for_signature', payloadResolved: found.payloadResolved === true, ...escrowView() });
    }
    // Signed (with or without a txid yet): read the ledger.
    if (!ledgerAllowed(response)) return undefined;
    let outcome;
    try {
      outcome = await ledger.findEscrowOutcome({ owner: escrow.owner, sequence: escrow.sequence, ...(found.hash ? { txHash: found.hash } : {}) });
    } catch {
      return sendJson(response, 502, { error: 'testnet_unavailable' });
    }
    if (outcome.state === 'released' || outcome.state === 'refunded') {
      const closed = await deliveryStore.closeEscrow(escrow.id, {
        status: outcome.state,
        closeTxHash: outcome.txHash,
        closedAt: outcome.closedAt ? Date.parse(outcome.closedAt) : undefined,
        closedBy: xrpl.isValidClassicAddress(outcome.account || '') ? outcome.account : 'ledger',
        releasedWithConfirmedProof: false,
        closeLedgerIndex: Number.isInteger(outcome.ledgerIndex) ? outcome.ledgerIndex : null,
      }, now());
      const current = closed || (await deliveryStore.getEscrow(escrow.id));
      return sendJson(response, 200, { network: NETWORK, state: current.status, escrowId: escrow.id, escrowStatus: current.status, changed: Boolean(closed) });
    }
    if (found.hash && Number.isInteger(found.lastLedgerSequence) && typeof ledger.validatedLedgerIndex === 'function') {
      let dropped = false;
      try {
        dropped = (await ledger.validatedLedgerIndex()) >= found.lastLedgerSequence;
      } catch {
        return sendJson(response, 502, { error: 'testnet_unavailable' });
      }
      if (dropped && outcome.state === 'open') return sendJson(response, 409, { error: 'escrow_tx_failed', txResult: 'LastLedgerSequence passed', ...escrowView() });
    }
    return sendJson(response, 202, { network: NETWORK, state: 'waiting_for_ledger', payloadResolved: true, ...escrowView() });
  }

  /**
   * Where a gift stands on its way to release. Derived from stored public facts; the ledger
   * stays the source of truth (POST /v1/deliveries/escrows/:id/check records the outcome).
   */
  async function releaseStateFor(kit) {
    if (kit.supersededByEscrowId) {
      return {
        state: 'superseded',
        supersededByEscrowId: kit.supersededByEscrowId,
        supersededAt: kit.supersededAt || null,
        escrow: null,
        proof: null,
      };
    }
    if (kit.status !== 'linked' || !kit.escrowId) return { state: 'not_linked', escrow: null, proof: null };
    const escrow = await deliveryStore.getEscrow(kit.escrowId);
    if (!escrow) return { state: 'not_linked', escrow: null, proof: null };
    if (escrow.status === 'released') return { state: 'released', escrow, proof: null };
    if (escrow.status !== 'funded') return { state: escrow.status, escrow, proof: null };
    const proofs = (await deliveryStore.listProofsForEscrows([escrow.id])).filter((p) => p.escrowId === escrow.id);
    const confirmed = proofs.find((p) => p.status === 'confirmed');
    if (confirmed) return { state: kit.charityHalf ? 'ready' : 'waiting_for_charity_half', escrow, proof: confirmed };
    if (proofs.some((p) => p.status === 'disputed')) return { state: 'disputed', escrow, proof: null };
    if (proofs.some((p) => p.status === 'pending')) return { state: 'waiting_for_charity_confirmation', escrow, proof: null };
    return { state: 'waiting_for_delivery_proof', escrow, proof: null };
  }

  function kitView(kit, release) {
    return {
      network: NETWORK,
      version: 2,
      made_on: 'donor_device',
      oracle_model: 'vendor_and_charity_keys',
      gift: {
        id: kit.giftId, needId: kit.needId, status: kit.status, escrowId: kit.escrowId, createTxHash: kit.createTxHash,
        destination: kit.destination, destinationTag: kit.destinationTag, amountDrops: kit.amountDrops, cancelAfter: kit.cancelAfter, createdAt: kit.createdAt,
      },
      condition: kit.condition,
      sealedEnvelope: kit.sealedEnvelope,
      oracleShares: kit.oracleShares,
      charityHalf: release.state === 'superseded' ? null : kit.charityHalf,
      charityHalfStatement: release.state === 'superseded' ? null : kit.charityHalfStatement,
      release: {
        state: release.state,
        ...(release.supersededByEscrowId ? { supersededByEscrowId: release.supersededByEscrowId, supersededAt: release.supersededAt || null } : {}),
        escrow: release.escrow ? { id: release.escrow.id, owner: release.escrow.owner, sequence: release.escrow.sequence, status: release.escrow.status, closeTxHash: release.escrow.closeTxHash, closedAt: release.escrow.closedAt || null } : null,
        releasePackage: release.state === 'ready' && release.proof ? release.proof.releasePackage : null,
      },
      note: 'Sealed on the donor\'s device. Share 1 opens only with the need\'s vendor key, share 2 only with its charity key; the charity half is share 2 re-locked to the vendor key after the charity confirmed delivery. VeriChar cannot open any of them.',
    };
  }

  /**
   * A gift's sealed release kit. Public on purpose: the envelope opens only with the sealing
   * key, and each share only with its own party's private key.
   */
  async function handleReleaseKit(response, condition) {
    const kit = await donorStore.getReleaseKit(condition.toUpperCase());
    if (!kit) return sendJson(response, 404, { error: 'release_kit_not_found' });
    return sendJson(response, 200, kitView(kit, await releaseStateFor(kit)));
  }

  /** Deterministic, ciphertext-only local backup download for a sealed release kit. */
  async function handleReleaseKitBackup(response, condition) {
    const kit = await donorStore.getReleaseKit(condition.toUpperCase());
    if (!kit) return sendJson(response, 404, { error: 'release_kit_not_found' });
    const backup = buildReleaseKitBackup(kit, { network: NETWORK });
    response.setHeader('content-disposition', `attachment; filename="${backupFilenameForCondition(kit.condition)}"`);
    return sendJson(response, 200, backup);
  }

  async function handleReleaseKeysRead(response, needId) {
    const loaded = await loadNeed(needId);
    if (!loaded) return sendJson(response, 404, { error: 'need_not_found' });
    const keys = await donorStore.getReleaseKeys(needId);
    let charityAddress = null;
    try { charityAddress = charityWallet(loaded.charity); } catch { charityAddress = null; }
    return sendJson(response, 200, {
      network: NETWORK, needId, ready: keysReady(keys),
      vendor: publicKeyView(keys.vendor), charity: publicKeyView(keys.charity),
      // H2: the accounts each key must be signed by (vendor = the escrow Destination).
      signers: { vendor: loaded.need.vendorAddress, charity: charityAddress },
    });
  }

  /**
   * Register the need's vendor key or charity key. The statement must be signed by the
   * need's vendor address (role vendor) or the charity's linked wallet (role charity).
   * Public keys only: a JWK with a private part is refused.
   */
  async function handleReleaseKeyRegister(request, response, needId) {
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    if (hasBearer(request)) return handleDeviceKeyRegister(request, response, needId, body);
    if (body.via === 'xaman') return handleVendorKeyXamanStart(request, response, needId, body);
    if (Object.keys(body).some((k) => !KEY_FIELDS.includes(k))) return sendJson(response, 400, { error: 'unknown_field' });
    if (!ROLES.includes(body.role)) return sendJson(response, 400, { error: 'invalid_role' });
    // New release keys, every role, are kept only in the account vault (keyVault.js). Keys registered earlier stay valid.
    if (body.keyProtection !== 'zk_vault') return sendJson(response, 400, { error: 'invalid_key_protection', note: 'New release keys are kept encrypted in your account key vault (Settings & Privacy). Set up your passcode or passkey there first.' });
    if (!body.publicKeyJwk || typeof body.publicKeyJwk !== 'object' || body.publicKeyJwk.d !== undefined) return sendJson(response, 400, { error: 'public_key_only' });
    let jwk;
    try {
      jwk = publicJwk(body.publicKeyJwk);
    } catch {
      return sendJson(response, 400, { error: 'invalid_release_key' });
    }
    const mlKem = parseMlKem(body);
    if (!mlKem.ok) return sendJson(response, 400, { error: 'invalid_release_key' });
    if (requirePostQuantum && !mlKem.value) return sendJson(response, 400, { error: 'release_key_not_post_quantum' });
    const loaded = await loadNeed(needId);
    if (!loaded) return sendJson(response, 404, { error: 'need_not_found' });
    let charityAddress;
    try {
      charityAddress = charityWallet(loaded.charity);
    } catch {
      return sendJson(response, 409, { error: 'charity_wallet_unavailable' });
    }
    if (body.role === 'vendor' && !loaded.need.vendorAddress) return sendJson(response, 409, { error: 'need_not_claimed' });
    // R16: the vendor and the charity are different parties.
    if (loaded.need.vendorAddress && charityAddress === loaded.need.vendorAddress) return sendJson(response, 409, { error: 'same_party' });
    const address = body.role === 'vendor' ? loaded.need.vendorAddress : charityAddress;
    const statement = partyKeys.keyStatement({ needId, role: body.role, address, publicKeyJwk: jwk, mlKemPublicKey: mlKem.value });
    const bad = partyKeys.verifyStatement(statement, { publicKey: body.publicKey, signature: body.signature });
    if (bad) return sendJson(response, 400, { error: 'key_statement_invalid', reason: bad, statement: statementWithoutAddress(statement) });
    // Mandatory passcode + 2FA for charity and vendor accounts covers the command-line path too
    // (oracleKeys.js sends VERICHAR_ACCOUNT_SESSION as X-VeriChar-Account-Session).
    if (!(await accountOk(request, response, body.role, address))) return undefined;
    const out = await donorStore.registerReleaseKey({
      needId, role: body.role, keyId: statement.keyId, publicKeyJwk: jwk, signerAddress: address,
      signerPublicKey: body.publicKey.toUpperCase(), signature: body.signature.toUpperCase(),
      keyProtection: 'zk_vault',
      ...(mlKem.value ? { mlKemPublicKey: mlKem.value } : {}),
    }, now());
    if (out.conflict) return sendJson(response, 409, { error: out.conflict });
    if (!out.existing) await deliveryStore.logNeedEvent(needId, 'release_key_registered', address, 'wallet', { role: body.role, keyId: statement.keyId, postQuantum: Boolean(mlKem.value) }, now());
    return sendJson(response, out.existing ? 200 : 201, { network: NETWORK, key: publicKeyView(out.key), statement });
  }

  // Vendor key from the browser, signed with Xaman. Pending requests are kept in the donor
  // store (migration 047) for ten minutes, so a restart or a second instance still finds them,
  // and a final outcome is kept so a retry gets the same answer. Nothing secret is kept: the
  // request secret is stored as a hash, and the key is public.
  const sha256 = (v) => createHash('sha256').update(v).digest();

  /**
   * Start: the vendor's (vendor.html) or the charity's (charity portal, H2) browser sends its
   * PUBLIC release key; Xaman will sign the key statement with that party's wallet.
   */
  async function handleVendorKeyXamanStart(request, response, needId, body) {
    if (Object.keys(body).some((k) => !XAMAN_KEY_FIELDS.includes(k))) return sendJson(response, 400, { error: 'unknown_field' });
    if (!validClientField(body)) return sendJson(response, 400, { error: 'invalid_client' });
    if (!ROLES.includes(body.role)) return sendJson(response, 400, { error: 'invalid_role' });
    const role = body.role;
    // New browser keys are always kept in the account vault (keyVault.js); nothing is kept only on a device.
    if (body.keyProtection !== 'zk_vault') return sendJson(response, 400, { error: 'invalid_key_protection', note: 'New release keys are kept encrypted in your account key vault (Settings & Privacy). Set up your passcode or passkey there first.' });
    if (!body.publicKeyJwk || typeof body.publicKeyJwk !== 'object' || body.publicKeyJwk.d !== undefined) return sendJson(response, 400, { error: 'public_key_only' });
    if (!xamanClient) return sendJson(response, 503, { error: 'xaman_not_configured' });
    let jwk;
    try {
      jwk = publicJwk(body.publicKeyJwk);
    } catch {
      return sendJson(response, 400, { error: 'invalid_release_key' });
    }
    const mlKem = parseMlKem(body);
    if (!mlKem.ok) return sendJson(response, 400, { error: 'invalid_release_key' });
    if (requirePostQuantum && !mlKem.value) return sendJson(response, 400, { error: 'release_key_not_post_quantum' });
    const loaded = await loadNeed(needId);
    if (!loaded) return sendJson(response, 404, { error: 'need_not_found' });
    if (role === 'vendor' && !loaded.need.vendorAddress) return sendJson(response, 409, { error: 'need_not_claimed' });
    let address = loaded.need.vendorAddress;
    if (role === 'charity') {
      try { address = charityWallet(loaded.charity); } catch { return sendJson(response, 409, { error: 'charity_wallet_unavailable' }); }
      if (loaded.need.vendorAddress && address === loaded.need.vendorAddress) return sendJson(response, 409, { error: 'same_party' });
    }
    if (!(await accountOk(request, response, role, address))) return undefined;
    const existing = (await donorStore.getReleaseKeys(needId)) || {};
    if (existing[role]) {
      return existing[role].keyId === partyKeys.keyIdFor(jwk, mlKem.value)
        ? sendJson(response, 200, { network: NETWORK, key: publicKeyView(existing[role]), alreadyRegistered: true })
        : sendJson(response, 409, { error: 'release_key_already_registered' });
    }
    const statement = partyKeys.keyStatement({ needId, role, address, publicKeyJwk: jwk, mlKemPublicKey: mlKem.value });
    const message = canonicalize(statement);
    const nowMs = now();
    if (!starts.hit('start', STARTS_PER_MINUTE).allowed) return sendJson(response, 429, { error: 'donor_busy' });
    const id = randomUUID();
    const secret = randomBytes(32).toString('hex');
    let created;
    try {
      const back = new URL(vendorPortalUrl);
      if (role === 'charity') {
        const portal = new URL(donorPortalUrl);
        portal.pathname = '/charity';
        back.href = portal.toString();
      }
      back.searchParams.set('need', needId);
      back.searchParams.set('key', id);
      created = await xamanClient.createSignIn({
        message, memoType: KEY_REQUEST_MEMO_TYPE, returnUrl: xamanReturnUrl(body, 'key', id, back.toString()),
        instruction: 'Register your VeriChar release key for this order. This sends nothing and costs nothing.',
      });
    } catch {
      return sendJson(response, 503, { error: 'xaman_unavailable' });
    }
    try {
      await donorStore.createReleaseKeyXamanRequest({
        id, needId, role, statement, message, jwk, mlKemPublicKey: mlKem.value, keyProtection: body.keyProtection || 'software',
        payloadUuid: String(created.uuid || '').toLowerCase(), secretHash: sha256(secret), createdAtMs: nowMs, expiresAtMs: nowMs + KEY_REQUEST_TTL_MS,
      });
    } catch {
      return sendJson(response, 503, { error: 'donor_unavailable' });
    }
    setXamanResumeCookie(request, response, 'releaseKey', id, sha256(secret), nowMs + KEY_REQUEST_TTL_MS);
    return sendJson(response, 201, {
      network: NETWORK, requestId: id, requestSecret: secret, statement,
      expiresAt: new Date(nowMs + KEY_REQUEST_TTL_MS).toISOString(),
      xaman: { signUrl: created.signUrl, qrUrl: created.qrUrl, websocketUrl: created.websocketUrl },
    });
  }

  /** Finish: record the vendor key once Xaman shows the vendor address signed its statement. */
  async function handleVendorKeyXamanFinish(request, response, requestId) {
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    const rec = await donorStore.getReleaseKeyXamanRequest(requestId);
    if (!rec) {
      clearGoneXamanResumeCookie(request, response, 'releaseKey', requestId);
      return sendJson(response, 410, { error: 'signature_request_expired' });
    }
    if (body.requestSecret === undefined) {
      if (!verifyXamanResumeCookie(request, 'releaseKey', requestId, rec.secretHash)) {
        clearGoneXamanResumeCookie(request, response, 'releaseKey', requestId);
        return sendJson(response, 403, { error: 'invalid_request_secret' });
      }
    } else {
      const given = typeof body.requestSecret === 'string' && /^[0-9a-f]{64}$/.test(body.requestSecret) ? sha256(body.requestSecret) : null;
      if (!given || !timingSafeEqual(given, rec.secretHash)) return sendJson(response, 403, { error: 'invalid_request_secret' });
    }
    const endResume = () => {
      if (body.requestSecret === undefined || verifyXamanResumeCookie(request, 'releaseKey', requestId, rec.secretHash)) {
        clearXamanResumeCookie(request, response, 'releaseKey', requestId);
      }
    };
    const role = rec.role || 'vendor';
    // A finished request keeps its answer, so a retry (mobile asks again 800 ms later) or a
    // restart gets the same result instead of "expired".
    if (rec.outcome) {
      endResume();
      if (rec.outcome === 'registered') {
        const key = ((await donorStore.getReleaseKeys(rec.needId)) || {})[role];
        if (key && key.keyId === rec.statement.keyId) {
          return sendJson(response, 200, { network: NETWORK, key: publicKeyView(key), statement: rec.statement, alreadyRegistered: true });
        }
        return sendJson(response, 409, { error: 'release_key_already_registered' });
      }
      if (rec.outcome === 'declined') return sendJson(response, 409, { error: 'signature_declined' });
      if (rec.outcome === 'wrong_wallet') return sendJson(response, 403, { error: 'wrong_wallet' });
      if (rec.outcome === 'invalid') return sendJson(response, 400, { error: 'key_statement_invalid', ...(rec.outcomeReason ? { reason: rec.outcomeReason } : {}) });
      return sendJson(response, 410, { error: 'signature_request_expired' });
    }
    if (rec.expiresAtMs <= now()) {
      await donorStore.finishReleaseKeyXamanRequest(requestId, 'expired', now());
      endResume();
      return sendJson(response, 410, { error: 'signature_request_expired' });
    }
    let payload;
    try {
      payload = await xamanClient.getPayload(rec.payloadUuid);
    } catch {
      return sendJson(response, 503, { error: 'xaman_unavailable' });
    }
    const result = verifySignedSignIn(payload, { payloadUuid: rec.payloadUuid, message: rec.message, expiresAtMs: rec.expiresAtMs, nowMs: now() });
    if (result.state === 'pending') return sendJson(response, 202, { state: 'waiting_for_signature', payloadResolved: result.payloadResolved === true });
    if (result.state === 'rejected' || result.state === 'expired') {
      const outcome = result.state === 'rejected' ? 'declined' : 'expired';
      await donorStore.finishReleaseKeyXamanRequest(requestId, outcome, now());
      endResume();
      return sendJson(response, 409, { error: outcome === 'declined' ? 'signature_declined' : 'signature_request_expired' });
    }
    if (result.state !== 'signed') {
      await donorStore.finishReleaseKeyXamanRequest(requestId, 'invalid', now(), result.reason || null);
      endResume();
      return sendJson(response, 400, { error: 'key_statement_invalid', reason: result.reason });
    }
    if (result.address !== rec.statement.address) {
      await donorStore.finishReleaseKeyXamanRequest(requestId, 'wrong_wallet', now());
      endResume();
      return sendJson(response, 403, { error: 'wrong_wallet' });
    }
    const blob = verifySignedMemoBlob(payload.response.hex, { message: rec.message, address: rec.statement.address, payloadUuid: rec.payloadUuid });
    if (!blob.valid) {
      await donorStore.finishReleaseKeyXamanRequest(requestId, 'invalid', now(), blob.reason || null);
      endResume();
      return sendJson(response, 400, { error: 'key_statement_invalid', reason: blob.reason });
    }
    const out = await donorStore.registerReleaseKey({
      needId: rec.needId, role, keyId: rec.statement.keyId, publicKeyJwk: rec.jwk, signerAddress: rec.statement.address,
      signerPublicKey: blob.publicKey, signature: blob.signature, signedBlob: String(payload.response.hex).toUpperCase(),
      payloadUuid: rec.payloadUuid,
      attestation: 'xaman_signin_memo', keyProtection: rec.keyProtection,
      ...(rec.mlKemPublicKey ? { mlKemPublicKey: rec.mlKemPublicKey } : {}),
    }, now());
    if (!out.conflict || out.conflict === 'release_key_already_registered') await donorStore.finishReleaseKeyXamanRequest(requestId, 'registered', now());
    if (out.conflict) { endResume(); return sendJson(response, 409, { error: out.conflict }); }
    if (!out.existing) await deliveryStore.logNeedEvent(rec.needId, 'release_key_registered', rec.statement.address, 'wallet', { role, keyId: rec.statement.keyId, attestation: 'xaman_signin_memo', postQuantum: Boolean(rec.mlKemPublicKey) }, now());
    clearXamanResumeCookie(request, response, 'releaseKey', requestId);
    return sendJson(response, out.existing ? 200 : 201, { network: NETWORK, key: publicKeyView(out.key), statement: rec.statement });
  }

  /**
   * The charity portal registers the charity's key (device-bound, or held in the charity's
   * zero-knowledge encrypted key vault and unlocked by passcode / Face ID / fingerprint) for
   * one need, under the charity's wallet sign-in. H2 (December 2026): the key statement must
   * also be signed by the charity wallet (publicKey + signature); a session alone is no
   * longer enough, so the donor's browser can verify the key without trusting VeriChar.
   * The Xaman route (via: 'xaman', role 'charity') gives the same signature without a
   * command line. Public keys only.
   */
  async function handleDeviceKeyRegister(request, response, needId, body) {
    if (body.via === 'xaman') return handleVendorKeyXamanStart(request, response, needId, body);
    if (Object.keys(body).some((k) => !DEVICE_KEY_FIELDS.includes(k))) return sendJson(response, 400, { error: 'unknown_field' });
    if (body.role !== 'charity') return sendJson(response, 400, { error: 'invalid_role' });
    if (body.keyProtection !== 'zk_vault') return sendJson(response, 400, { error: 'invalid_key_protection', note: 'New release keys are kept encrypted in your account key vault (Settings & Privacy). Set up your passcode or passkey there first.' });
    if (!body.publicKeyJwk || typeof body.publicKeyJwk !== 'object' || body.publicKeyJwk.d !== undefined) return sendJson(response, 400, { error: 'public_key_only' });
    let jwk;
    try {
      jwk = publicJwk(body.publicKeyJwk);
    } catch {
      return sendJson(response, 400, { error: 'invalid_release_key' });
    }
    const mlKem = parseMlKem(body);
    if (!mlKem.ok) return sendJson(response, 400, { error: 'invalid_release_key' });
    if (requirePostQuantum && !mlKem.value) return sendJson(response, 400, { error: 'release_key_not_post_quantum' });
    const loaded = await loadNeed(needId);
    if (!loaded) return sendJson(response, 404, { error: 'need_not_found' });
    const ctx = await charityWalletSession(request, response, loaded);
    if (!ctx) return undefined;
    const address = ctx.session.address;
    if (address === loaded.need.vendorAddress) return sendJson(response, 409, { error: 'same_party' });
    if (!(await accountOk(request, response, 'charity', address))) return undefined;
    const statement = partyKeys.keyStatement({ needId, role: 'charity', address, publicKeyJwk: jwk, mlKemPublicKey: mlKem.value });
    if (body.publicKey === undefined || body.signature === undefined) {
      return sendJson(response, 400, { error: 'key_statement_invalid', reason: 'wallet_signature_required', statement: statementWithoutAddress(statement) });
    }
    const bad = partyKeys.verifyStatement(statement, { publicKey: body.publicKey, signature: body.signature });
    if (bad) return sendJson(response, 400, { error: 'key_statement_invalid', reason: bad, statement: statementWithoutAddress(statement) });
    const out = await donorStore.registerReleaseKey({
      needId, role: 'charity', keyId: statement.keyId, publicKeyJwk: jwk, signerAddress: address,
      signerPublicKey: body.publicKey.toUpperCase(), signature: body.signature.toUpperCase(), attestation: 'wallet_signature',
      keyProtection: body.keyProtection, ...(mlKem.value ? { mlKemPublicKey: mlKem.value } : {}),
    }, now());
    if (out.conflict) return sendJson(response, 409, { error: out.conflict });
    if (!out.existing) await deliveryStore.logNeedEvent(needId, 'release_key_registered', address, 'wallet', { role: 'charity', keyId: statement.keyId, keyProtection: body.keyProtection, postQuantum: Boolean(mlKem.value) }, now());
    return sendJson(response, out.existing ? 200 : 201, { network: NETWORK, key: publicKeyView(out.key), statement });
  }

  /**
   * The charity's half, re-locked to the vendor key on the charity's device after it
   * confirmed delivery (R35). Signed by the charity wallet that registered the charity key
   * and signed the confirmation. Storing it makes the gift ready for the vendor's
   * auto-release engine. It is ciphertext: only the vendor key opens it.
   */
  async function handleCharityHalf(request, response, condition) {
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    const fromPortal = hasBearer(request) || request.headers['x-verichar-account-session'] !== undefined;
    if (Object.keys(body).some((k) => !(fromPortal ? DEVICE_HALF_FIELDS : HALF_FIELDS).includes(k))) return sendJson(response, 400, { error: 'unknown_field' });
    const kit = await donorStore.getReleaseKit(condition);
    if (!kit) return sendJson(response, 404, { error: 'release_kit_not_found' });
    if (kit.supersededByEscrowId) {
      return sendJson(response, 409, { error: 'escrow_superseded_by_rollover', supersededByEscrowId: kit.supersededByEscrowId });
    }
    const release = await releaseStateFor(kit);
    if (release.state === 'ready' || release.state === 'released') {
      if (kit.charityHalf && canonicalize(kit.charityHalf) === canonicalize(body.half)) {
        return sendJson(response, 200, { network: NETWORK, release: { state: release.state } });
      }
      return sendJson(response, 409, { error: 'charity_half_already_set' });
    }
    if (release.state !== 'waiting_for_charity_half') return sendJson(response, 409, { error: 'gift_not_confirmed', state: release.state });
    const keys = await donorStore.getReleaseKeys(kit.needId);
    if (!keysReady(keys)) return sendJson(response, 409, { error: 'release_keys_not_registered' });
    const shapeError = await checkCharityHalfShape(body.half, kit.condition, keys.vendor);
    if (shapeError) return sendJson(response, 400, { error: shapeError });
    // The signer is the charity wallet: the one that registered the charity key and signed
    // the delivery confirmation.
    const address = keys.charity.signerAddress;
    if (release.proof.receiverAddress !== address) return sendJson(response, 409, { error: 'charity_wallet_changed' });
    const statement = partyKeys.charityHalfStatement({ condition: kit.condition, address, half: body.half });
    let stored;
    let releaseGate = true;
    if (fromPortal) {
      // The charity's browser re-locked the half with its device-bound key; the charity's
      // wallet sign-in (the same wallet that confirmed delivery) attests it.
      const loaded = await loadNeed(kit.needId);
      if (!loaded) return sendJson(response, 404, { error: 'need_not_found' });
      const ctx = await charityWalletSession(request, response, loaded);
      if (!ctx) return undefined;
      if (ctx.session.address !== address) return sendJson(response, 403, { error: 'wrong_wallet' });
      const fromAccount = ctx.session.authMethod === 'account';
      let checked = request;
      if (fromAccount && request.headers['x-verichar-account-session'] === undefined) {
        checked = { headers: { ...request.headers, 'x-verichar-account-session': ctx.token }, method: request.method, url: request.url, _vericharOriginalRequest: request };
      }
      if (!accountGateBypassed(accountGate)) {
        if (!accountGate || typeof accountGate.requireFullSession !== 'function' || typeof accountGate.consumeStepUp !== 'function') return gateUnavailable(sendJson, response);
        releaseGate = await accountGate.requireFullSession(checked, response, { role: 'charity', address, fresh: true, grant: { action: 'release_handoff', resourceId: release.proof.id } });
        if (!releaseGate) return undefined;
      }
      stored = { ...statement, attestation: fromAccount ? 'charity_account_session' : 'charity_wallet_session' };
    } else {
      const bad = partyKeys.verifyStatement(statement, { publicKey: body.publicKey, signature: body.signature });
      if (bad) return sendJson(response, 400, { error: 'charity_half_statement_invalid', reason: bad, statement: statementWithoutAddress(statement) });
      if (!(await accountOk(request, response, 'charity', address))) return undefined;
      stored = { ...statement, attestation: 'wallet_signature', publicKey: body.publicKey.toUpperCase(), signature: body.signature.toUpperCase() };
    }
    // M4: the vendor is re-screened (OFAC address, SAM.gov name) before the step that lets its
    // engine release the gift.
    const screenedNeed = screeningGate ? await portalStore.getNeed(kit.needId) : null;
    if (!(await screen(response, { vendorAddress: kit.destination, vendorName: screenedNeed ? screenedNeed.vendorName : null }))) return undefined;
    if (releaseGate !== true && !(await accountGate.consumeStepUp(response, releaseGate))) return undefined;
    const saved = await donorStore.setCharityHalf(kit.condition, { half: body.half, statement: stored }, now());
    if (saved.conflict) return sendJson(response, 409, { error: saved.conflict });
    if (!saved.existing) {
      await deliveryStore.logNeedEvent(kit.needId, 'charity_half_relocked', address, stored.attestation === 'charity_account_session' ? 'account' : 'wallet', { escrowId: kit.escrowId, halfHash: statement.halfHash }, now());
    }
    return sendJson(response, saved.existing ? 200 : 201, { network: NETWORK, release: { state: 'ready' }, releaseKit: `/v1/custody/release-kits/${kit.condition}` });
  }

  /**
   * Zero-custody pre-expiry escrow rollover: prepares an unsigned replacement EscrowCreate
   * with an extended CancelAfter before the original escrow expires. Never holds funds or
   * signs for the donor.
   */
  async function handleRollover(request, response, id) {
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    if (Object.keys(body).some((k) => !ROLLOVER_FIELDS.includes(k))) return sendJson(response, 400, { error: 'unknown_field' });
    const { method, newCancelAfter } = body;
    if (!validClientField(body) || (body.client !== undefined && method !== 'xaman')) return sendJson(response, 400, { error: 'invalid_client' });
    const account = body.account === undefined || body.account === '' ? null : body.account;
    if (!['xaman', 'manual'].includes(method)) return sendJson(response, 400, { error: 'invalid_method' });
    if (account !== null && (typeof account !== 'string' || !xrpl.isValidClassicAddress(account))) return sendJson(response, 400, { error: 'invalid_account' });
    if (method === 'xaman' && !xamanClient) return sendJson(response, 503, { error: 'xaman_not_configured' });
    const condition = typeof body.condition === 'string' ? body.condition.toUpperCase() : '';
    if (!CONDITION_RE.test(condition)) return sendJson(response, 400, { error: 'invalid_condition' });
    if (!Number.isInteger(newCancelAfter)) return sendJson(response, 400, { error: 'invalid_cancel_after' });

    const nowMs = now();
    const originalGift = await donorStore.getRequest(id);
    const escrow = originalGift && originalGift.escrowId
      ? await deliveryStore.getEscrow(originalGift.escrowId)
      : await deliveryStore.getEscrow(id);
    if (!escrow) return sendJson(response, 404, { error: 'escrow_not_found' });

    const loaded = await loadNeed(escrow.needId);
    if (!loaded) return sendJson(response, 404, { error: 'need_not_found' });
    const need = loaded.need;
    const keys = await donorStore.getReleaseKeys(need.id);
    const paused = pausedReason(keys);
    if (paused) return sendJson(response, 409, { error: paused });
    let charityAddress = null;
    try { charityAddress = charityWallet(loaded.charity); } catch { charityAddress = null; }
    const walletProblem = charityWalletReason(keys, charityAddress);
    if (walletProblem) return sendJson(response, 409, { error: walletProblem });

    let kitError;
    try {
      kitError = await checkReleaseKitShape({ sealedEnvelope: body.sealedEnvelope, oracleShares: body.oracleShares }, {
        condition, needId: need.id, destination: need.vendorAddress, destinationTag: need.destinationTag, amountDrops: String(escrow.amountDrops),
      }, keys, { requirePostQuantum });
    } catch {
      kitError = 'release_kit_wrong_gift';
    }
    if (kitError) return sendJson(response, 400, { error: kitError });

    if (!(await screen(response, { vendorAddress: need.vendorAddress, vendorName: need.vendorName, donorAccount: account || escrow.owner }))) return undefined;

    let lastLedgerSequence = null;
    if (method === 'manual') {
      if (!ledgerAllowed(response)) return undefined;
      try {
        lastLedgerSequence = (await ledger.validatedLedgerIndex()) + gifts.MANUAL_LEDGER_WINDOW;
      } catch {
        return sendJson(response, 502, { error: 'testnet_unavailable' });
      }
    }

    const credState = await readRecipientCredentialState(need.vendorAddress);
    if (credState && credState.exists === false) {
      recordProtocolCounter('credential_not_accepted');
      return sendJson(response, 409, { error: 'credential_not_accepted' });
    }
    // The replacement keeps the original escrow's shipping tier snapshot.
    const shipping = shippingSnapshotOf(escrow);

    let built;
    try {
      built = gifts.buildDonorEscrowRollover({
        escrow,
        need,
        condition,
        newCancelAfter,
        account,
        nowMs: credState && Number.isInteger(credState.closeTime) ? fromXrplTime(credState.closeTime) : nowMs,
        lastLedgerSequence,
        credentialExpiration: credState ? credState.expiration : null,
        credentialAccepted: credState ? credState.accepted : undefined,
        credentialExpiryBufferSeconds: DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS,
      });
    } catch (err) {
      if (err.code === 'credential_window_too_short') recordProtocolCounter('credential_window_too_short');
      if (err.code === 'credential_not_accepted') recordProtocolCounter('credential_not_accepted');
      const status = ['invalid_condition', 'invalid_account', 'invalid_cancel_after'].includes(err.code) ? 400 : 409;
      return sendJson(response, status, {
        error: err.code || 'rollover_rejected',
        ...(err.remainingSeconds !== undefined ? { remainingSeconds: err.remainingSeconds } : {}),
        ...(err.requiredSeconds !== undefined ? { requiredSeconds: err.requiredSeconds } : {}),
        ...(err.minCancelAfter !== undefined ? { minCancelAfter: err.minCancelAfter } : {}),
        ...(err.maxAllowedCancelAfter !== undefined ? { maxAllowedCancelAfter: err.maxAllowedCancelAfter } : {}),
      });
    }

    let startIndex = null;
    if (method === 'xaman') {
      startIndex = await startLedgerIndex(ledger);
      if (startIndex === null) return sendJson(response, 502, { error: 'testnet_unavailable' });
    }
    const holdSeconds = method === 'manual' ? MANUAL_RESERVATION_SECONDS : gifts.RESERVATION_SECONDS;
    const started = await donorStore.startRequest({
      ...(startIndex !== null ? { startLedgerIndex: startIndex } : {}),
      id: randomUUID(),
      needId: need.id,
      condition,
      sealedEnvelope: body.sealedEnvelope,
      oracleShares: body.oracleShares,
      destination: need.vendorAddress,
      destinationTag: need.destinationTag,
      amountDrops: String(escrow.amountDrops),
      cancelAfter: newCancelAfter,
      method,
      donorAccount: account || escrow.owner || null,
      lastLedgerSequence,
      expiresAt: nowMs + holdSeconds * 1000,
      shippingTier: shipping.shippingTier,
      shippingCutoffSeconds: shipping.shippingCutoffSeconds,
      rolledOverFromEscrowId: escrow.id,
    }, nowMs);
    if (started.conflict) return sendJson(response, 409, { error: started.conflict });

    await deliveryStore.logNeedEvent(need.id, 'escrow_rollover_prepared', account || escrow.owner || 'donor', 'donor', {
      rolledOverFromEscrowId: escrow.id,
      replacementGiftId: started.id,
      previousCancelAfter: escrow.cancelAfter,
      newCancelAfter,
      rolloverStatus: 'prepared',
    }, nowMs);

    const out = {
      network: NETWORK,
      rollover: {
        ...built.rollover,
        replacementGiftId: started.id,
      },
      gift: {
        id: started.id,
        method,
        needId: need.id,
        destinationTag: need.destinationTag,
        heldUntil: heldUntilOf(started),
        condition: started.condition,
        rolledOverFromEscrowId: escrow.id,
      },
      releaseKit: {
        url: `/v1/custody/release-kits/${started.condition}`,
        backupUrl: `/v1/custody/release-kits/${started.condition}/backup`,
        keys: { vendor: keys.vendor.keyId, charity: keys.charity.keyId },
      },
      unsignedTx: built.unsignedTx,
      labels: LABELS,
    };
    if (method === 'xaman') {
      try {
        const created = await xamanClient.createPayload(gifts.xamanTxPayloadBody(built.unsignedTx, {
          returnUrl: xamanReturnUrl(body, 'gift', started.id, returnUrl({ gift: started.id })),
          instruction: `Replace gift escrow (later CancelAfter; temp 2x lockup until original expires) for ${need.quantity} × ${need.item} (XRPL Testnet). Replacement escrow for ${need.vendorName}, tag ${need.destinationTag}.`.slice(0, 280),
          kind: 'donor_escrow_rollover',
        }));
        await donorStore.setPayload(started.id, created.uuid);
        out.xaman = { signUrl: created.signUrl, qrUrl: created.qrUrl, websocketUrl: created.websocketUrl };
      } catch {
        await releaseIfSupported(started.id);
        return sendJson(response, 503, { error: 'xaman_unavailable' });
      }
    }
    return sendJson(response, 201, issueGiftProof(request, response, out, started, body));
  }

  /** The vendor's linked gifts and where each stands; what the auto-release engine polls. */
  async function handleReleaseQueue(response, vendor) {
    if (typeof vendor !== 'string' || !xrpl.isValidClassicAddress(vendor)) return sendJson(response, 400, { error: 'invalid_vendor' });
    const nowMs = now();
    const kits = await donorStore.listLinkedKitsForDestination(vendor);
    const gifts = [];
    const needs = new Map();
    for (const kit of kits) {
      if (!needs.has(kit.needId)) needs.set(kit.needId, await portalStore.getNeed(kit.needId));
      const need = needs.get(kit.needId);
      // M6: the need's stored dollar invoice total (null when none was entered: never converted from XRP),
      // next to its on-chain XRP total, so the vendor's order rows show dollars and reveal XRP on hover / tap.
      const view = need ? presentNeed(need) : null;
      const shipping = shippingSnapshotOf(kit);
      const cutoff = Number.isInteger(kit.cancelAfter)
        ? { ...shipmentCutoffStatus(kit.cancelAfter, nowMs, shipping.shippingCutoffSeconds), shippingTier: shipping.shippingTier }
        : null;
      gifts.push({
        ...kitView(kit, await releaseStateFor(kit)),
        shipmentCutoff: cutoff,
        need: view ? { id: view.id, amountUsd: view.amountUsd, totalXrp: view.totalXrp, currency: view.currency } : null,
      });
    }
    let ledgerFee = null;
    if (ledger && typeof ledger.readFee === 'function') {
      try { ledgerFee = await ledger.readFee(); } catch { ledgerFee = null; }
    }
    return sendJson(response, 200, {
      network: NETWORK,
      serverNowRipple: toXrplTime(nowMs),
      vendor,
      gifts,
      ...(ledgerFee ? { ledgerFee } : {}),
    });
  }

  return async function handleDonor(request, response, url) {
    const path = url.pathname;
    try {
      const kitMatch = ROUTES.releaseKit.exec(path);
      if (kitMatch) {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handleReleaseKit(response, kitMatch[1]), true;
      }
      const kitBackupMatch = ROUTES.releaseKitBackup.exec(path);
      if (kitBackupMatch) {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handleReleaseKitBackup(response, kitBackupMatch[1]), true;
      }
      const halfMatch = ROUTES.charityHalf.exec(path);
      if (halfMatch) {
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        return await handleCharityHalf(request, response, halfMatch[1].toUpperCase()), true;
      }
      const keysMatch = ROUTES.releaseKeys.exec(path);
      if (keysMatch) {
        if (request.method === 'GET') return await handleReleaseKeysRead(response, keysMatch[1].toLowerCase()), true;
        if (request.method === 'POST') return await handleReleaseKeyRegister(request, response, keysMatch[1].toLowerCase()), true;
        return methodNotAllowed(response, 'GET, POST'), true;
      }
      const keyReqMatch = ROUTES.keyRequestFinish.exec(path);
      if (keyReqMatch) {
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        return await handleVendorKeyXamanFinish(request, response, keyReqMatch[1].toLowerCase()), true;
      }
      if (path === '/v1/custody/release-queue') {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handleReleaseQueue(response, url.searchParams.get('vendor')), true;
      }
      if (path === '/v1/donor/needs') {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handleNeeds(response), true;
      }
      if (path === '/v1/donor/gifts') {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handleMyGifts(response, url.searchParams.get('account'), request), true;
      }
      if (path === '/v1/donor/gifts/records' || path === '/v1/donor/gifts/records.csv') {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handleGiftRecords(request, response, url), true;
      }
      if (path === '/v1/donor/resume') {
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        await handleResume(request, response);
        return true;
      }
      for (const [re, handler] of [[ROUTES.quote, handleQuote], [ROUTES.start, handleStart], [ROUTES.finish, handleFinish], [ROUTES.refundXaman, handleRefundXaman], [ROUTES.refundStatus, handleRefundStatus], [ROUTES.rollover, handleRollover]]) {
        const m = re.exec(path);
        if (!m) continue;
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        await handler(request, response, m[1].toLowerCase());
        return true;
      }
    } catch (error) {
      if (error && error.name === 'JsonDepthError') throw error;
      console.error('Donor request failed.');
      if (!response.headersSent) sendJson(response, 503, { error: 'donor_unavailable' });
      return true;
    }
    return false;
  };
}

module.exports = { createDonorRoutes, DONOR_LABELS: LABELS };
