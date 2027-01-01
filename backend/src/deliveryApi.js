'use strict';

/**
 * Delivery confirmation routes (Testnet). Mounted by api.js before the charity portal.
 *
 * Public (anyone; the vendor proves itself by signing with the escrow Destination key):
 *   GET  /v1/deliveries/needs/:needId              need, its gifts, proofs, and timeline
 *   GET  /v1/deliveries/needs/:needId/candidates   unlinked ledger escrows that fund it exactly
 *   GET  /v1/deliveries/needs/:needId/vendor-account   vendor account settings (RequireDest)
 *   POST /v1/deliveries/needs/:needId/escrows      link a donor escrow { owner, sequence }
 *   POST /v1/deliveries/escrows/:escrowId/check    re-read the ledger (released / refunded)
 *   POST /v1/deliveries/escrows/:escrowId/proofs   vendor starts a proof { evidence, deliveredAt, location }
 *   POST /v1/deliveries/signatures/:id/finish      vendor signature (Xaman or manual)
 * Charity session:
 *   GET  /v1/charity/deliveries                    the charity's gifts, timelines, audit trail
 *   POST /v1/charity/deliveries/:proofId/decision  start a confirm or dispute { decision, reason?, location (confirm) }
 *   POST /v1/charity/deliveries/signatures/:id/finish   charity signature (Xaman or manual)
 *
 * Rules: an email session can view but never confirm or dispute (403
 * wallet_signature_required). Every decision is a wallet signature over a statement
 * bound to the need, the escrow, its condition, the bundle hash, and the Tier 2
 * countersignature hash. A confirmation passes the existing fail-closed release gate
 * (vendorVerification.evaluateVendorReleaseGate) against the validated ledger before it
 * is recorded, and the result is an UNSIGNED EscrowFinish.
 *
 * Location consent (deliveryLocation.js): the vendor's proof and the charity's confirmation
 * each need explicit GPS / photo-metadata consent plus the device's GPS fix and the photo
 * metadata fingerprint (400 location_consent_required / gps_required /
 * photo_metadata_required). They are sealed (AES-256-GCM) into a private table in the same
 * step and never appear in any response, proof bundle, statement, memo, or the ledger.
 * Step-up: when account security is enforced (ACCOUNT_SECURITY_ENFORCED / Mainnet), starting
 * and finishing a CONFIRMATION also need a full account session that re-checked the passcode
 * or second factor within the last 5 minutes (403 step_up_required). Reporting a problem is
 * never blocked by step-up. Starting a VENDOR delivery proof needs the same fresh full vendor
 * session for the escrow Destination wallet, and the check is SINGLE USE (accountGate.consumeStepUp):
 * one passcode / second-factor re-check authorizes exactly one proof, so every proof needs a new
 * fresh vault unlock + re-check (403 step_up_required, singleUse). Nothing here signs, submits,
 * or receives a seed, key, preimage, or fulfillment. The compliance_closed doors in
 * compliance.js are not touched: VeriChar accepts no donation and submits no transaction.
 */

const { NETWORK } = require('./config');
const { accountGateBypassed, gateUnavailable } = require('./accountSecurityEnforcement');
const { setXamanResumeCookie, verifyXamanResumeCookie, clearXamanResumeCookie, clearGoneXamanResumeCookie } = require('./xamanResumeCookie');
const { xamanReturnUrl } = require('./mobileReturn');
const { createHash, randomBytes, randomUUID, timingSafeEqual } = require('node:crypto');
const xrpl = require('xrpl');
const { presentNeed, toClassicAddress } = require('./charityPortal');
const { maskCharity, protectedApplication, publicNeedView } = require('./charityBio');
const { assertNoSecretKeys } = require('./auditMemo');
const { decryptPrivateData, getApplicationDataKey } = require('./applicationData');
const { createSlidingWindow } = require('./securityHeaders');
const vv = require('./vendorVerification');
const statements = require('./deliveryStatements');
const delivery = require('./deliveryConfirmation');
const { shippingSnapshotOf } = require('./shippingTiers');
const rolloverPrompt = require('./rolloverPrompt');
const records = require('./branchRecords');
const location = require('./deliveryLocation');
const xaman = require('./xamanSignIn');
const { toXrplTime, fromXrplTime } = require('./xrplEpoch');

const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';
const ROUTES = {
  need: new RegExp(`^/v1/deliveries/needs/(${UUID})$`, 'i'),
  candidates: new RegExp(`^/v1/deliveries/needs/(${UUID})/candidates$`, 'i'),
  vendorAccount: new RegExp(`^/v1/deliveries/needs/(${UUID})/vendor-account$`, 'i'),
  link: new RegExp(`^/v1/deliveries/needs/(${UUID})/escrows$`, 'i'),
  check: new RegExp(`^/v1/deliveries/escrows/(${UUID})/check$`, 'i'),
  proofs: new RegExp(`^/v1/deliveries/escrows/(${UUID})/proofs$`, 'i'),
  vendorFinish: new RegExp(`^/v1/deliveries/signatures/(${UUID})/finish$`, 'i'),
  decision: new RegExp(`^/v1/charity/deliveries/(${UUID})/decision$`, 'i'),
  charityFinish: new RegExp(`^/v1/charity/deliveries/signatures/(${UUID})/finish$`, 'i'),
};
const HEX64 = /^[0-9a-f]{64}$/;
const CODE_HASH_RE = /^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/;
const LEDGER_READS_PER_MINUTE = 60;
const XAMAN_STARTS_PER_MINUTE = 20;
// New proofs use delivery.DELIVERY_START_BUFFER_SECONDS (15 minutes before CancelAfter).
const sha256 = (value) => createHash('sha256').update(value).digest('hex');

const LABELS = Object.freeze({
  network: 'XRPL Testnet only. Mainnet is disabled.',
  custody: 'VeriChar never holds funds, keys, or the release secret. The gift stays locked on the XRP Ledger until it is paid to the vendor or returned to the donor.',
  evidence: 'Files never leave the vendor\'s device. Only their fingerprints (SHA-256) are shared and signed.',
  decision: 'Confirming or reporting a problem needs your charity wallet. It signs a short statement: no XRP is sent and there is no fee.',
  emailSession: 'Signed in with email: you can follow deliveries, but confirming or reporting a problem needs a wallet sign-in.',
  dispute: 'Reporting a problem pauses this gift. VeriChar does not decide disputes. If the gift is not paid out, the donor can be refunded once the refund window opens.',
  release: 'Paying out is automatic once the charity confirms: the vendor\'s own release engine, on the vendor\'s computer, submits the release. VeriChar prepares the unsigned transaction only and never holds the release secret.',
  location: 'Your GPS location and the photo\'s details are required with your consent. They are encrypted and kept private: they are never shown to donors, the public, or on shelter pages.',
});

function sameSecret(secret, hash) {
  if (typeof secret !== 'string' || !HEX64.test(secret) || typeof hash !== 'string') return false;
  return timingSafeEqual(Buffer.from(sha256(secret), 'hex'), Buffer.from(hash, 'hex'));
}


function appendSetCookie(response, cookieStr) {
  if (!response || typeof response.setHeader !== 'function') return;
  const existing = typeof response.getHeader === 'function' ? response.getHeader('set-cookie') : undefined;
  if (!existing) response.setHeader('set-cookie', [cookieStr]);
  else if (Array.isArray(existing)) response.setHeader('set-cookie', existing.concat(cookieStr));
  else response.setHeader('set-cookie', [String(existing), cookieStr]);
}

// HttpOnly resume cookie so a new tab after Xaman can finish a signed vendor proof
// without putting the request secret in localStorage or the return URL.
function setProofResumeCookie(request, response, requestId, secretHash, expiresAt) {
  setXamanResumeCookie(request, response, 'vendorProof', requestId, secretHash, expiresAt);
}

function readProofResumeCookie(request, requestId, secretHash) {
  return verifyXamanResumeCookie(request, 'vendorProof', requestId, secretHash);
}

function createDeliveryRoutes({
  sendJson,
  readBody,
  portalStore,
  deliveryStore,
  resolveCharity,
  charityAuth,
  applicationDataKey,
  ledger,
  xamanClient = null,
  now = Date.now,
  codeHash,
  vendorTrust = { trustedReceivers: new Set() },
  vendorPortalUrl = 'https://verichar.net/vendor',
  charityPortalUrl = 'https://verichar.net/charity',
  accountGate = null,
  // Mobile push outbox (mobilePushApi.js createMobilePushNotifier): enqueue only, never sends inline, never throws.
  pushNotifier = null,
  // Vendor shipments (carrier status + delayed_in_transit flag) for charity / donor gift views.
  vendorStore = null,
  // Optional donor store for rollover supersede lock checks.
  donorStore = null,
}) {
  if (portalStore && portalStore.kind === 'memory' && deliveryStore && typeof deliveryStore.bindCurrentPayee === 'function') {
    deliveryStore.bindCurrentPayee((id) => portalStore.currentPayee(id));
  }
  const ledgerReads = createSlidingWindow({ windowMs: 60_000, now, maxKeys: 1 });
  const xamanStarts = createSlidingWindow({ windowMs: 60_000, now, maxKeys: 1 });

  const methodNotAllowed = (response, allow) => {
    response.setHeader('allow', allow);
    return sendJson(response, 405, { error: 'method_not_allowed' });
  };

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

  /** Parse and seal the mandatory location block; sends the 400 / 503 itself and returns null. */
  function sealedLocation(response, body, { role, proofId, signatureRequestId = null, nowMs }) {
    let parsed;
    try {
      parsed = location.parseLocationEvidence(body.location, { nowMs });
    } catch (error) {
      if (error instanceof location.LocationEvidenceError) {
        sendJson(response, 400, { error: error.code, message: error.message, consentVersion: location.CONSENT_VERSION });
        return null;
      }
      throw error;
    }
    try {
      return location.sealLocationEvidence(parsed, { role, proofId, signatureRequestId, dataKey: applicationDataKey, nowMs });
    } catch {
      // Fail closed: never store coordinates without encryption.
      sendJson(response, 503, { error: 'location_privacy_unavailable' });
      return null;
    }
  }

  /** Fresh (stepped-up) charity account session for a release confirmation. */
  async function charityStepUp(request, response, address, confirmationId) {
    if (accountGateBypassed(accountGate)) return true;
    if (!accountGate || typeof accountGate.requireFullSession !== 'function') return gateUnavailable(sendJson, response);
    // A charity that sent its account session as a bearer token gets the same fresh step-up check.
    const auth = request.headers.authorization;
    let checked = request;
    if (request.headers['x-verichar-account-session'] === undefined
        && typeof auth === 'string' && /^Bearer vcas_[0-9a-f]{64}$/.test(auth)) {
      checked = { headers: { ...request.headers, 'x-verichar-account-session': auth.slice(7) }, method: request.method, url: request.url, _vericharOriginalRequest: request };
    }
    return (await accountGate.requireFullSession(checked, response, { role: 'charity', address, fresh: true, grant: { action: 'delivery_confirm', resourceId: confirmationId } })) || false;
  }

  /**
   * Fresh (stepped-up) vendor account session for a delivery proof, bound to the escrow's
   * Destination wallet. Returns true when not enforced, the session ctx when it passed, or null
   * after answering 403. The ctx's step-up is spent with spendVendorStepUp right before the
   * proof is stored, so one check never covers a second proof.
   */
  async function vendorStepUp(request, response, address, escrowId) {
    if (accountGateBypassed(accountGate)) return true;
    if (!accountGate || typeof accountGate.requireFullSession !== 'function') return gateUnavailable(sendJson, response);
    return accountGate.requireFullSession(request, response, { role: 'vendor', address, fresh: true, grant: { action: 'proof_submit', resourceId: escrowId } });
  }
  async function spendVendorStepUp(response, gate) {
    if (gate === true) return true;
    // Fail closed: an enforcing gate without single-use support never lets a proof through.
    if (!accountGate || typeof accountGate.consumeStepUp !== 'function') {
      sendJson(response, 503, { error: 'account_security_unavailable' });
      return false;
    }
    return accountGate.consumeStepUp(response, gate);
  }

  function ledgerAllowed(response) {
    if (ledgerReads.hit('ledger', LEDGER_READS_PER_MINUTE).allowed) return true;
    response.setHeader('retry-after', '60');
    sendJson(response, 429, { error: 'ledger_busy' });
    return false;
  }

  /**
   * A non-draft need of a verified charity, with the charity's linked wallet.
   * VeriNow relief needs are anchored to a verified 'verinow_relief' application and reuse
   * this same zero-custody path. The VeriNow pre-hooks still fail closed on those shared
   * routes while VERINOW_TESTNET is unset or the network is not Testnet.
   */
  async function loadNeed(needId) {
    const need = await portalStore.getNeed(needId);
    if (!need || need.status === 'draft') return null;
    const charity = await resolveCharity(need.applicationId);
    if (!charity || !['charity', 'verinow_relief', 'veripro_member'].includes(charity.kind) || charity.status !== 'verified') return null;
    return { need, charity };
  }

  function charityWallet(charity) {
    const privateData = decryptPrivateData(charity, getApplicationDataKey(applicationDataKey));
    return toClassicAddress(privateData.xrplAccount);
  }

  function pickProof(proofs, escrowId) {
    const mine = proofs.filter((p) => p.escrowId === escrowId);
    return mine.find((p) => ['pending', 'confirmed', 'disputed'].includes(p.status))
      || mine.find((p) => p.status === 'expired') || null;
  }

  /**
   * Shipping tier snapshot, delayed_in_transit flag, and the zero-custody rollover prompt for
   * each gift, keyed by escrow id. Read-only.
   */
  async function transitFor(escrows, proofs, nowMs) {
    const ids = escrows.map((e) => e.id);
    const shipments = vendorStore && ids.length ? await vendorStore.listShipmentsForEscrows(ids) : [];
    const byEscrow = new Map(shipments.map((x) => [x.escrowId, x]));
    const needIds = [...new Set(escrows.map((e) => e.needId))];
    const events = needIds.length ? await deliveryStore.listEvents(needIds) : [];
    const submitted = new Set(events
      .filter((e) => e.action === 'escrow_rollover_prepared' && e.details && e.details.rolledOverFromEscrowId)
      .map((e) => e.details.rolledOverFromEscrowId));
    const out = new Map();
    for (const escrow of escrows) {
      const shipment = byEscrow.get(escrow.id) || null;
      const snap = shippingSnapshotOf(escrow);
      const proof = proofs.find((p) => p.escrowId === escrow.id && p.status === 'confirmed');
      out.set(escrow.id, {
        shippingTier: snap.shippingTier,
        shippingCutoffSeconds: snap.shippingCutoffSeconds,
        shipmentStatus: shipment ? shipment.status : null,
        delay: rolloverPrompt.presentDelay(shipment),
        rolloverPrompt: rolloverPrompt.evaluateRolloverPrompt({
          escrow,
          shipment,
          charityConfirmed: Boolean(proof),
          nowMs,
          rolloverSubmitted: submitted.has(escrow.id),
        }),
      });
    }
    return out;
  }

  async function giftsFor(needs, nowMs, { includeRelease = true, includeTransit = false } = {}) {
    await deliveryStore.expireProofs(nowMs);
    const escrows = await deliveryStore.listEscrowsForNeeds(needs.map((n) => n.id));
    const proofs = await deliveryStore.listProofsForEscrows(escrows.map((e) => e.id));
    const byNeed = new Map(needs.map((n) => [n.id, []]));
    const transit = includeTransit ? await transitFor(escrows, proofs, nowMs) : null;
    for (const escrow of escrows) {
      const proof = pickProof(proofs, escrow.id);
      const need = needs.find((n) => n.id === escrow.needId);
      byNeed.get(escrow.needId).push({
        escrow,
        proof,
        view: {
          escrow: delivery.presentEscrow(escrow),
          proof: delivery.presentProof(proof, { nowMs, includeRelease }),
          timeline: delivery.giftTimeline({ need, escrow, proof, nowMs }),
          ...(transit ? transit.get(escrow.id) : {}),
        },
      });
    }
    return byNeed;
  }

  /**
   * Match an escrow to a need (deliveryConfirmation.matchEscrow). The legacy fallback is
   * allowed only when no other need pays the same vendor the same amount.
   */
  async function matchFor(facts, need, { expectedAmountDrops = null } = {}) {
    let legacyAmbiguous = false;
    // A USD-only need stores no drops. When the caller did not pass the quoted drops, use the
    // quoted drops of the gift request that made this escrow's condition, if it is for this need.
    if (expectedAmountDrops == null && need.totalDrops == null && facts && typeof facts.condition === 'string'
      && donorStore && typeof donorStore.getReleaseKit === 'function') {
      const kit = await donorStore.getReleaseKit(facts.condition.toUpperCase());
      if (kit && kit.needId === need.id && kit.amountDrops != null) expectedAmountDrops = String(kit.amountDrops);
    }
    const lookupDrops = expectedAmountDrops != null ? expectedAmountDrops : need.totalDrops;
    if (facts && lookupDrops != null && delivery.legacyPreTagEligible(facts, need)) {
      const peers = await portalStore.listNeedsByVendorAmount(need.vendorAddress, lookupDrops);
      legacyAmbiguous = peers.some((n) => n.id !== need.id);
    }
    return delivery.matchEscrow(facts, need, { legacyAmbiguous, nowMs: now(), expectedAmountDrops });
  }

  // ------------------------------------------------------------- public reads

  async function handleNeedRead(response, needId) {
    const loaded = await loadNeed(needId);
    if (!loaded) return sendJson(response, 404, { error: 'need_not_found' });
    const nowMs = now();
    const gifts = (await giftsFor([loaded.need], nowMs)).get(needId);
    return sendJson(response, 200, {
      network: NETWORK,
      need: publicNeedView(presentNeed(loaded.need, { nowMs }), protectedApplication(loaded.charity), loaded.charity.public_bio || loaded.charity.bio || null, loaded.need),
      charity: maskCharity({ id: loaded.charity.id, name: loaded.charity.public_name || '' }, loaded.charity.public_bio || loaded.charity.bio || null),
      stage: delivery.needDeliveryStage(loaded.need, gifts, nowMs),
      gifts: gifts.map((g) => g.view),
      timeline: gifts.length ? null : delivery.giftTimeline({ need: loaded.need, escrow: null, proof: null, nowMs }),
      labels: LABELS,
    });
  }

  async function handleCandidates(response, needId) {
    const loaded = await loadNeed(needId);
    if (!loaded) return sendJson(response, 404, { error: 'need_not_found' });
    if (!ledgerAllowed(response)) return undefined;
    let found;
    try {
      found = await ledger.listEscrowsTo(loaded.need.vendorAddress);
    } catch {
      return sendJson(response, 502, { error: 'testnet_unavailable' });
    }
    const candidates = [];
    const refused = [];
    // Escrows carrying another need's tag belong to that need: not shown as refused here.
    const peerTags = loaded.need.totalDrops != null
      ? new Set((await portalStore.listNeedsByVendorAmount(loaded.need.vendorAddress, loaded.need.totalDrops))
        .filter((n) => n.id !== loaded.need.id).map((n) => n.destinationTag))
      : new Set();
    for (const facts of found) {
      if (await deliveryStore.findEscrowByOwnerSequence(facts.owner, facts.sequence)) continue;
      const match = await matchFor(facts, loaded.need);
      if (match.reason) {
        // Same vendor and amount but not usable: say why (for example, no destination tag).
        if (loaded.need.totalDrops != null && facts.amount === String(loaded.need.totalDrops) && !peerTags.has(facts.destinationTag) && ['escrow_missing_destination_tag', 'escrow_wrong_destination_tag',
          'legacy_escrow_ambiguous', 'escrow_memo_names_other_need'].includes(match.reason)) {
          refused.push({ owner: facts.owner, sequence: facts.sequence, destinationTag: facts.destinationTag, reason: match.reason,
            createTxUrl: delivery.explorerTx(facts.createTxHash) });
        }
        continue;
      }
      candidates.push({
        owner: facts.owner,
        sequence: facts.sequence,
        destinationTag: facts.destinationTag,
        matchMethod: match.method,
        amountDrops: facts.amount,
        refundWindowOpensAt: new Date(fromXrplTime(facts.cancelAfter)).toISOString(),
        createTxHash: facts.createTxHash,
        createTxUrl: delivery.explorerTx(facts.createTxHash),
      });
    }
    return sendJson(response, 200, { network: NETWORK, destinationTag: loaded.need.destinationTag, candidates, refused: refused.slice(0, 10) });
  }

  async function handleVendorAccount(response, needId) {
    const loaded = await loadNeed(needId);
    if (!loaded) return sendJson(response, 404, { error: 'need_not_found' });
    if (!ledgerAllowed(response)) return undefined;
    let settings;
    try {
      settings = await ledger.accountSettings(loaded.need.vendorAddress);
    } catch {
      return sendJson(response, 502, { error: 'testnet_unavailable' });
    }
    return sendJson(response, 200, {
      network: NETWORK,
      address: loaded.need.vendorAddress,
      destinationTag: loaded.need.destinationTag,
      ...settings,
      // AccountSet with SetFlag asfRequireDest (1); the vendor signs it in its own wallet.
      requireDestTx: settings.requireDestTag ? null : { TransactionType: 'AccountSet', Account: loaded.need.vendorAddress, SetFlag: 1 },
    });
  }

  // ------------------------------------------------------------- public writes

  async function handleLink(request, response, needId) {
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    const { owner } = body;
    const sequence = body.sequence;
    if (typeof owner !== 'string' || !xrpl.isValidClassicAddress(owner)) return sendJson(response, 400, { error: 'invalid_escrow_owner' });
    if (!Number.isInteger(sequence) || sequence < 1 || sequence > 4294967295) return sendJson(response, 400, { error: 'invalid_escrow_sequence' });
    const loaded = await loadNeed(needId);
    if (!loaded) return sendJson(response, 404, { error: 'need_not_found' });
    if (!ledgerAllowed(response)) return undefined;
    const out = await linkFromLedger(loaded, owner, sequence);
    return sendJson(response, out.status, out.body);
  }

  /**
   * Read one escrow from the validated ledger, match it to the need, and link it.
   * Shared by the public link route and the donor flow (donorApi.js).
   * @param {{ need: object }} loaded loadNeed() result
   * @param {{ condition?: string }} [expect] the donor flow also requires its assigned condition
   * @returns {Promise<{ status: number, body: object, escrow?: object }>}
   */
  async function linkFromLedger(loaded, owner, sequence, expect = {}) {
    const needId = loaded.need.id;
    let facts;
    try {
      facts = await ledger.readEscrow({ owner, sequence });
    } catch {
      return { status: 502, body: { error: 'testnet_unavailable' } };
    }
    const expectedAmountDrops = expect.amountDrops != null
      ? String(expect.amountDrops)
      : (expect.giftRequest && expect.giftRequest.amountDrops != null ? String(expect.giftRequest.amountDrops) : null);
    const match = await matchFor(facts, loaded.need, { expectedAmountDrops });
    const mismatch = match.reason;
    if (mismatch) {
      const rejected = { status: mismatch === 'escrow_not_found' ? 404 : 409, body: { error: mismatch, destinationTag: loaded.need.destinationTag } };
      // Only the request's own escrow may free its reservation.
      if (mismatch === 'escrow_cancel_after_passed' && expect.giftRequest) {
        rejected.releaseReservation = require('./donorGiftOwnership').escrowBelongsToRequest(facts, expect.giftRequest, { originalOwner: expect.originalOwner || null });
      }
      return rejected;
    }
    if (expect.condition && facts.condition !== expect.condition) return { status: 409, body: { error: 'escrow_condition_mismatch' } };
    if (Number.isInteger(expect.minCancelAfter) && !(facts.cancelAfter > expect.minCancelAfter)) {
      return { status: 409, body: { error: 'rollover_cancel_after_not_extended' } };
    }
    const result = await deliveryStore.linkEscrow({
      matchMethod: match.method,
      id: randomUUID(),
      needId,
      owner,
      sequence,
      condition: facts.condition,
      destination: facts.destination,
      destinationTag: facts.destinationTag,
      amountDrops: facts.amount,
      cancelAfter: facts.cancelAfter,
      finishAfter: facts.finishAfter,
      createTxHash: facts.createTxHash,
      createLedgerIndex: Number.isInteger(facts.createLedgerIndex) ? facts.createLedgerIndex : null,
      createdOnLedgerAt: typeof facts.createdAt === 'string' && Number.isFinite(Date.parse(facts.createdAt)) ? facts.createdAt : null,
      // Shipping tier snapshot (immutable for this escrow): the gift request's snapshot when the
      // donor flow linked it, otherwise the need's current snapshot.
      ...(() => {
        const snap = shippingSnapshotOf(expect.shipping || loaded.need);
        return { shippingTier: snap.shippingTier, shippingCutoffSeconds: snap.shippingCutoffSeconds };
      })(),
    }, now());
    if (result.conflict) return { status: 409, body: { error: result.conflict } };
    return { status: 201, body: { network: NETWORK, escrow: delivery.presentEscrow(result) }, escrow: result };
  }

  async function handleCheck(request, response, escrowId) {
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    if (body.txHash !== undefined && (typeof body.txHash !== 'string' || !/^[0-9A-Fa-f]{64}$/.test(body.txHash))) {
      return sendJson(response, 400, { error: 'invalid_tx_hash' });
    }
    const escrow = await deliveryStore.getEscrow(escrowId);
    if (!escrow) return sendJson(response, 404, { error: 'escrow_not_found' });
    if (escrow.status !== 'funded') return sendJson(response, 200, { network: NETWORK, escrow: delivery.presentEscrow(escrow), changed: false });
    if (!ledgerAllowed(response)) return undefined;
    let outcome;
    try {
      outcome = await ledger.findEscrowOutcome({ owner: escrow.owner, sequence: escrow.sequence, txHash: body.txHash });
    } catch {
      return sendJson(response, 502, { error: 'testnet_unavailable' });
    }
    if (outcome.state === 'released' || outcome.state === 'refunded') {
      const proofs = await deliveryStore.listProofsForEscrows([escrow.id]);
      const closed = await deliveryStore.closeEscrow(escrow.id, {
        status: outcome.state,
        closeTxHash: outcome.txHash,
        closedAt: outcome.closedAt ? Date.parse(outcome.closedAt) : undefined,
        closedBy: xrpl.isValidClassicAddress(outcome.account || '') ? outcome.account : 'ledger',
        releasedWithConfirmedProof: proofs.some((p) => p.status === 'confirmed'),
        closeLedgerIndex: Number.isInteger(outcome.ledgerIndex) ? outcome.ledgerIndex : null,
      }, now());
      const current = closed || (await deliveryStore.getEscrow(escrow.id));
      if (pushNotifier && closed && outcome.state === 'released') {
        await pushNotifier.notify({ eventType: 'escrow_release_confirmed', resourceId: escrow.id, role: 'vendor', address: escrow.destination });
        const confirmed = proofs.find((p) => p.status === 'confirmed');
        if (confirmed) await pushNotifier.notify({ eventType: 'escrow_release_confirmed', resourceId: escrow.id, role: 'charity', address: confirmed.receiverAddress });
      }
      return sendJson(response, 200, { network: NETWORK, escrow: delivery.presentEscrow(current), changed: Boolean(closed) });
    }
    return sendJson(response, 200, {
      network: NETWORK,
      escrow: delivery.presentEscrow(escrow),
      changed: false,
      ledger: outcome.state === 'open' ? 'still_locked' : 'closed_not_found_in_recent_history',
    });
  }

  async function startXaman(statement, { instruction, returnUrl }) {
    if (!xamanClient) return null;
    if (!xamanStarts.hit('xaman', XAMAN_STARTS_PER_MINUTE).allowed) return { busy: true };
    const created = await xamanClient.createSignIn({ message: statement, memoType: statements.STATEMENT_MEMO_TYPE, instruction, returnUrl });
    return created;
  }

  async function handleProofStart(request, response, escrowId) {
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    const nowMs = now();
    const escrow = await deliveryStore.getEscrow(escrowId);
    if (!escrow) return sendJson(response, 404, { error: 'escrow_not_found' });
    if (escrow.status !== 'funded') return sendJson(response, 409, { error: 'gift_closed', status: escrow.status });
    if (donorStore && typeof donorStore.isEscrowSuperseded === 'function' && await donorStore.isEscrowSuperseded(escrowId)) {
      return sendJson(response, 409, { error: 'escrow_superseded_by_rollover' });
    }
    const gate = await vendorStepUp(request, response, escrow.destination, escrowId);
    if (!gate) return undefined;
    const loaded = await loadNeed(escrow.needId);
    if (!loaded) return sendJson(response, 404, { error: 'need_not_found' });
    if (loaded.charity.flagged_at) return sendJson(response, 409, { error: 'charity_under_review' });
    const policy = delivery.evidencePolicyReason(body.evidence);
    if (policy) return sendJson(response, 400, { error: policy });
    if (body.visualCode !== undefined && body.visualCode !== null && String(body.visualCode).trim() !== '') {
      let vc;
      try {
        vc = delivery.verifyDeliveryVisualCode(escrow.condition, body.visualCode);
      } catch {
        vc = { valid: false };
      }
      if (!vc.valid) return sendJson(response, 400, { error: 'visual_code_mismatch' });
    }
    const proofId = randomUUID();
    const locationEvidence = sealedLocation(response, body, { role: 'vendor', proofId, nowMs });
    if (!locationEvidence) return undefined;
    await deliveryStore.expireProofs(nowMs);
    const live = (await deliveryStore.listProofsForEscrows([escrowId])).find((p) => ['pending', 'confirmed', 'disputed'].includes(p.status));
    if (live) return sendJson(response, 409, { error: live.status === 'disputed' ? 'gift_disputed' : 'gift_has_live_proof' });
    const nowRipple = toXrplTime(nowMs);
    if (delivery.deliveryStartTooClose(escrow.cancelAfter, nowMs)) {
      return sendJson(response, 409, { error: 'refund_window_too_close' });
    }
    const secondsLeft = escrow.cancelAfter - nowRipple;

    let receiverAddress;
    try {
      receiverAddress = charityWallet(loaded.charity);
    } catch {
      receiverAddress = null;
    }
    if (!receiverAddress) return sendJson(response, 409, { error: 'charity_wallet_unavailable' });

    let bundle;
    try {
      bundle = vv.createPodBundle({
        escrowOwner: escrow.owner,
        escrowSequence: escrow.sequence,
        condition: escrow.condition,
        vendorAddress: escrow.destination,
        receiverAddress,
        receiverRole: 'charity',
        evidenceHashes: Array.isArray(body.evidence) ? body.evidence.map((e) => ({ kind: e && e.kind, sha256: typeof e?.sha256 === 'string' ? e.sha256.toLowerCase() : e?.sha256 })) : body.evidence,
        deliveredAt: body.deliveredAt,
        ttlSeconds: Math.min(delivery.PROOF_TTL_SECONDS, secondsLeft),
        nowMs,
      });
    } catch (error) {
      return sendJson(response, 400, { error: error.reason || 'invalid_proof' });
    }
    const bundleHash = vv.podBundleHash(bundle);
    if (typeof deliveryStore.findDuplicateEvidenceHash === 'function') {
      const dup = await deliveryStore.findDuplicateEvidenceHash(escrowId, bundle.evidence_hashes);
      if (dup) return sendJson(response, 409, { error: 'duplicate_evidence_hash', sha256: dup.sha256 });
    }
    const issuedAt = new Date(Math.floor(nowMs / 1000) * 1000).toISOString();
    const statement = statements.buildVendorStatement({
      need_id: escrow.needId,
      escrow_owner: escrow.owner,
      escrow_sequence: escrow.sequence,
      bundle_hash: bundleHash,
      vendor_address: escrow.destination,
      issued_at: issuedAt,
      nonce: randomBytes(32).toString('hex'),
    });
    const requestId = randomUUID();
    const requestSecret = randomBytes(32).toString('hex');
    const expiresAt = new Date(nowMs + delivery.SIGNATURE_REQUEST_TTL_SECONDS * 1000).toISOString();
    // Spend the vendor's fresh check last, after every validation, so a refused request does
    // not burn it, and right before the proof is stored, so a replay can never store a second.
    if (!(await spendVendorStepUp(response, gate))) return undefined;
    let created = null;
    try {
      const storedProof = await deliveryStore.createProof({
        id: proofId, escrowId, needId: escrow.needId, bundle, bundleHash, receiverAddress,
        vendorStatement: statement, expiresAt: bundle.expires_at, locationEvidence,
      }, nowMs);
      if (storedProof && storedProof.conflict === 'duplicate_evidence_hash') {
        return sendJson(response, 409, { error: 'duplicate_evidence_hash', ...(storedProof.sha256 ? { sha256: storedProof.sha256 } : {}) });
      }
      created = await startXaman(statement, {
        instruction: 'Sign your VeriChar proof of delivery. This sends no XRP and costs nothing.',
        returnUrl: xamanReturnUrl(body, 'proof', requestId, `${vendorPortalUrl}?need=${escrow.needId}&sign=${requestId}`),
      });
      if (created && created.busy) created = null;
      await deliveryStore.createSignatureRequest({
        id: requestId, purpose: 'vendor_proof', proofId, signerAddress: escrow.destination,
        secretHash: sha256(requestSecret), statement, payloadUuid: created ? created.uuid : null, expiresAt,
      });
    } catch (error) {
      if (created && created.uuid && xamanClient.cancelPayload) await xamanClient.cancelPayload(created.uuid);
      console.error(`Vendor proof could not start (${error && error.code ? error.code : 'error'}).`);
      return sendJson(response, 503, { error: 'delivery_unavailable' });
    }
    const proof = await deliveryStore.getProof(proofId);
    setProofResumeCookie(request, response, requestId, sha256(requestSecret), expiresAt);
    return sendJson(response, 201, {
      network: NETWORK,
      proof: delivery.presentProof(proof, { nowMs }),
      requestId,
      requestSecret,
      statement,
      signer: escrow.destination,
      xaman: created ? { signUrl: created.signUrl, qrUrl: created.qrUrl, websocketUrl: created.websocketUrl } : null,
      expiresAt,
      labels: LABELS,
    });
  }

  /**
   * Shared signature check for a stored request: Xaman (fetch and verify the signed
   * SignIn) or manual (a raw statement signature). Sends the error answer itself and
   * returns null, or returns the signature object to store.
   */
  async function resolveSignature(response, requestRecord, body, { resumedByCookie = false, request = null, kind = null, requestId = null } = {}) {
    const nowMs = now();
    const secretOk = resumedByCookie && body.requestSecret === undefined
      ? Boolean(requestRecord)
      : Boolean(requestRecord) && sameSecret(body.requestSecret, requestRecord.secretHash);
    if (!secretOk) {
      if (request && kind && body.requestSecret === undefined) clearGoneXamanResumeCookie(request, response, kind, requestId);
      sendJson(response, 404, { error: 'signature_request_not_found' });
      return null;
    }
    const endResume = () => {
      if (request) {
        const cookieKind = requestRecord.purpose === 'vendor_proof' ? 'vendorProof' : 'charityDecision';
        if (resumedByCookie || verifyXamanResumeCookie(request, cookieKind, requestRecord.id, requestRecord.secretHash)) {
          clearXamanResumeCookie(request, response, cookieKind, requestRecord.id);
        }
      }
    };
    if (requestRecord.consumedAt) {
      endResume();
      if (requestRecord.outcome === 'rejected') { sendJson(response, 409, { error: 'signature_rejected' }); return null; }
      if (requestRecord.outcome === 'expired') { sendJson(response, 409, { error: 'signature_expired' }); return null; }
      if (requestRecord.outcome === 'invalid') { sendJson(response, 409, { error: 'signature_invalid' }); return null; }
      sendJson(response, 409, { error: 'signature_request_used' });
      return null;
    }
    if (Date.parse(requestRecord.expiresAt) <= nowMs) {
      await deliveryStore.finishSignatureRequest(requestRecord.id, 'expired', nowMs);
      endResume();
      sendJson(response, 410, { error: 'signature_request_expired' });
      return null;
    }
    let signature;
    if (body.signature !== undefined) {
      signature = body.signature;
      if (!signature || typeof signature !== 'object' || signature.format !== statements.FORMAT_RAW) {
        sendJson(response, 400, { error: 'invalid_signature' });
        return null;
      }
    } else {
      if (!xamanClient || !requestRecord.payloadUuid) {
        sendJson(response, 400, { error: 'signature_required' });
        return null;
      }
      let payload;
      try {
        payload = await xamanClient.getPayload(requestRecord.payloadUuid);
      } catch {
        sendJson(response, 503, { error: 'xaman_unavailable' });
        return null;
      }
      const result = xaman.verifySignedSignIn(payload, { payloadUuid: requestRecord.payloadUuid, message: requestRecord.statement });
      if (result.state === 'pending') {
        sendJson(response, 202, { state: 'pending', payloadResolved: result.payloadResolved === true });
        return null;
      }
      if (result.state !== 'signed') {
        await deliveryStore.finishSignatureRequest(requestRecord.id, result.state === 'invalid' ? 'invalid' : result.state, nowMs);
        endResume();
        sendJson(response, 409, { error: `signature_${result.state}` });
        return null;
      }
      signature = {
        format: statements.FORMAT_XAMAN,
        statement: requestRecord.statement,
        signed_tx: String(payload.response.hex).toUpperCase(),
        payload_uuid: requestRecord.payloadUuid,
      };
    }
    const checked = statements.verifyStatementSignature(signature, {
      statement: requestRecord.statement,
      address: requestRecord.signerAddress,
      payloadUuid: body.signature === undefined ? requestRecord.payloadUuid : undefined,
    });
    if (!checked.valid) {
      // A manual signature can be corrected and sent again; a rejected Xaman signature cannot.
      if (body.signature === undefined) endResume();
      if (checked.reason === 'signer_mismatch') {
        sendJson(response, 403, { error: 'wrong_wallet' });
      } else {
        sendJson(response, 400, { error: 'invalid_signature', reason: checked.reason });
      }
      return null;
    }
    return signature;
  }

  async function handleVendorFinish(request, response, requestId) {
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    const record = await deliveryStore.getSignatureRequest(requestId);
    if (record && record.purpose !== 'vendor_proof') return sendJson(response, 404, { error: 'signature_request_not_found' });
    const resumedByCookie = body.requestSecret === undefined && Boolean(record)
      && readProofResumeCookie(request, requestId, record.secretHash);
    const signature = await resolveSignature(response, record, body, { resumedByCookie, request, kind: 'vendorProof', requestId });
    if (!signature) return undefined;
    const nowMs = now();
    if (!(await deliveryStore.finishSignatureRequest(requestId, 'signed', nowMs))) {
      clearXamanResumeCookie(request, response, 'vendorProof', requestId);
      return sendJson(response, 409, { error: 'signature_request_used' });
    }
    const result = await deliveryStore.activateProof(record.proofId, signature, nowMs);
    if (result.conflict) {
      clearXamanResumeCookie(request, response, 'vendorProof', requestId);
      return sendJson(response, 409, { error: result.conflict });
    }
    clearXamanResumeCookie(request, response, 'vendorProof', requestId);
    if (pushNotifier) await pushNotifier.notify({ eventType: 'charity_confirmation_requested', resourceId: result.id, role: 'charity', address: result.receiverAddress });
    return sendJson(response, 200, { network: NETWORK, proof: delivery.presentProof(result, { nowMs }) });
  }

  // ------------------------------------------------------------- charity

  const walletRequired = (response) => sendJson(response, 403, { error: 'wallet_signature_required', message: LABELS.emailSession });

  /** GET /v1/charity/records: received gifts and deliveries for the signed-in charity's own needs, plus CSV. */
  async function handleCharityRecords(request, response, url) {
    const ctx = await charityAuth.requireSession(request, response);
    if (!ctx) return undefined;
    if (!charityAuth.requireVerified(ctx, response, { allowFlagged: true })) return undefined;
    try {
      const q = records.parseRecordsQuery(url.searchParams, {
        scope: 'charity', forceCsv: url.pathname === '/v1/charity/records.csv',
      });
      const report = await records.charityRecords({
        portalStore, deliveryStore, applicationId: ctx.application.id, query: q, network: NETWORK, nowMs: ctx.nowMs,
      });
      if (q.format === 'csv') {
        return records.sendCsv(response, records.charityRecordsCsv(report),
          'verichar-charity-records-' + (q.year === null ? 'all' : q.year) + '.csv');
      }
      return sendJson(response, 200, report);
    } catch (error) {
      if (error instanceof records.EarningsError) {
        return sendJson(response, error.status, { error: error.code, field: error.field });
      }
      throw error;
    }
  }

  async function handleCharityList(request, response) {
    const ctx = await charityAuth.requireSession(request, response);
    if (!ctx) return undefined;
    if (!charityAuth.requireVerified(ctx, response, { allowFlagged: true })) return undefined;
    const needs = (await portalStore.listNeedsForCharity(ctx.application.id)).filter((n) => n.status !== 'draft');
    const byNeed = await giftsFor(needs, ctx.nowMs, { includeTransit: true });
    const funded = needs.filter((n) => byNeed.get(n.id).length > 0);
    const events = await deliveryStore.listEvents(funded.map((n) => n.id));
    const canDecide = ctx.session.authMethod !== 'email';
    return sendJson(response, 200, {
      network: NETWORK,
      canDecide,
      wallet: ctx.session.address,
      needs: funded.map((need) => ({
        need: presentNeed(need, { nowMs: ctx.nowMs }),
        stage: delivery.needDeliveryStage(need, byNeed.get(need.id), ctx.nowMs),
        gifts: byNeed.get(need.id).map((g) => ({
          ...g.view,
          canConfirm: canDecide && g.proof && delivery.proofStatus(g.proof, ctx.nowMs) === 'pending'
            && g.proof.receiverAddress === ctx.session.address && !ctx.application.flagged_at,
          canDispute: canDecide && g.proof && delivery.proofStatus(g.proof, ctx.nowMs) === 'pending'
            && g.proof.receiverAddress === ctx.session.address,
        })),
        audit: events.filter((e) => e.needId === need.id),
      })),
      disputeReasons: Object.entries(delivery.DISPUTE_REASON_LABELS).map(([code, label]) => ({ code, label })),
      labels: LABELS,
    });
  }

  async function loadCharityProof(ctx, response, proofId) {
    await deliveryStore.expireProofs(ctx.nowMs);
    const proof = await deliveryStore.getProof(proofId);
    const need = proof ? await portalStore.getNeed(proof.needId) : null;
    if (!proof || !need || need.applicationId !== ctx.application.id) {
      sendJson(response, 404, { error: 'proof_not_found' });
      return null;
    }
    return { proof, need };
  }

  async function handleDecisionStart(request, response, proofId) {
    const ctx = await charityAuth.requireSession(request, response);
    if (!ctx) return undefined;
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    if (ctx.session.authMethod === 'email') return walletRequired(response);
    const decision = body.decision;
    if (!statements.DECISIONS.includes(decision)) return sendJson(response, 400, { error: 'invalid_decision' });
    // Re-screening pauses confirmations, but a charity can always report a problem.
    if (!charityAuth.requireVerified(ctx, response, { allowFlagged: decision === 'dispute' })) return undefined;
    let reason;
    if (decision === 'dispute') {
      reason = body.reason;
      if (!statements.DISPUTE_REASONS.includes(reason)) return sendJson(response, 400, { error: 'invalid_reason' });
    }
    const loaded = await loadCharityProof(ctx, response, proofId);
    if (!loaded) return undefined;
    const { proof } = loaded;
    if (proof.status !== 'pending') return sendJson(response, 409, { error: 'proof_not_pending', status: proof.status });
    if (proof.receiverAddress !== ctx.session.address) return sendJson(response, 403, { error: 'wrong_wallet' });
    const escrow = await deliveryStore.getEscrow(proof.escrowId);
    if (!escrow || escrow.status !== 'funded') return sendJson(response, 409, { error: 'gift_closed' });

    const nowMs = ctx.nowMs;
    const requestId = randomUUID();
    let locationEvidence = null;
    if (decision === 'confirm') {
      if (!(await charityStepUp(request, response, proof.receiverAddress, proof.id))) return undefined;
      locationEvidence = sealedLocation(response, body, { role: 'charity', proofId, signatureRequestId: requestId, nowMs });
      if (!locationEvidence) return undefined;
    }
    const statement = statements.buildDecisionStatement({
      decision,
      need_id: proof.needId,
      escrow_owner: escrow.owner,
      escrow_sequence: escrow.sequence,
      condition: escrow.condition,
      bundle_hash: proof.bundleHash,
      countersign_sha256: vv.podCountersignHash(proof.bundle, proof.vendorSignature),
      receiver_address: proof.receiverAddress,
      reason: decision === 'dispute' ? reason : 'none',
      issued_at: new Date(Math.floor(nowMs / 1000) * 1000).toISOString(),
      nonce: randomBytes(32).toString('hex'),
    });
    const requestSecret = randomBytes(32).toString('hex');
    const expiresAt = new Date(nowMs + delivery.SIGNATURE_REQUEST_TTL_SECONDS * 1000).toISOString();
    let created = null;
    try {
      created = await startXaman(statement, {
        instruction: decision === 'confirm'
          ? 'Confirm this delivery for your charity. This sends no XRP and costs nothing.'
          : 'Report a problem with this delivery. This sends no XRP and costs nothing.',
        returnUrl: xamanReturnUrl(body, 'decision', requestId, `${charityPortalUrl}?decision=${requestId}`),
      });
      if (created && created.busy) created = null;
      await deliveryStore.createSignatureRequest({
        id: requestId, purpose: decision === 'confirm' ? 'charity_confirm' : 'charity_dispute', proofId,
        applicationId: ctx.application.id, signerAddress: proof.receiverAddress, secretHash: sha256(requestSecret),
        statement, disputeReason: reason || null, payloadUuid: created ? created.uuid : null, expiresAt, locationEvidence,
      });
    } catch (error) {
      if (created && created.uuid && xamanClient.cancelPayload) await xamanClient.cancelPayload(created.uuid);
      console.error(`Delivery decision could not start (${error && error.code ? error.code : 'error'}).`);
      return sendJson(response, 503, { error: 'delivery_unavailable' });
    }
    setXamanResumeCookie(request, response, 'charityDecision', requestId, sha256(requestSecret), expiresAt);
    return sendJson(response, 201, {
      network: NETWORK,
      requestId,
      requestSecret,
      decision,
      statement,
      signer: proof.receiverAddress,
      xaman: created ? { signUrl: created.signUrl, qrUrl: created.qrUrl, websocketUrl: created.websocketUrl } : null,
      expiresAt,
    });
  }

  function releasePackage(gate, escrow, proof, nowMs) {
    return {
      version: 1,
      network: NETWORK,
      prepared_at: new Date(nowMs).toISOString(),
      need_id: proof.needId,
      bundle_hash: proof.bundleHash,
      escrow: {
        owner: escrow.owner,
        sequence: escrow.sequence,
        condition: escrow.condition,
        destination: escrow.destination,
        destination_tag: escrow.destinationTag,
        amount_drops: String(escrow.amountDrops),
        match_method: escrow.matchMethod || 'destination_tag',
        cancel_after: escrow.cancelAfter,
        refund_window_opens_at: new Date(fromXrplTime(escrow.cancelAfter)).toISOString(),
      },
      unsigned_escrow_finish: gate.unsigned_escrow_finish,
      audit_event: gate.audit_event,
      audit_data: gate.audit_data,
      fulfillment_required: true,
      signing: 'not_signed_by_verichar',
      how_to_release: 'Automatic: the charity unlocks its device in the Charity Portal (passcode, fingerprint or Face ID) and its browser re-locks the charity half of the release key to the vendor key (POST /v1/custody/release-kits/<condition>/charity-half), and the vendor\'s own auto-release engine (npm run oracle:auto-release) recovers the fulfillment on the vendor\'s machine and submits EscrowFinish. VeriChar never holds the fulfillment and submits nothing.',
    };
  }

  async function handleCharityFinish(request, response, requestId) {
    const ctx = await charityAuth.requireSession(request, response);
    if (!ctx) return undefined;
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    if (ctx.session.authMethod === 'email') return walletRequired(response);
    const record = await deliveryStore.getSignatureRequest(requestId);
    if (record && (record.applicationId !== ctx.application.id || record.purpose === 'vendor_proof')) {
      return sendJson(response, 404, { error: 'signature_request_not_found' });
    }
    const resumedByCookie = body.requestSecret === undefined && Boolean(record)
      && verifyXamanResumeCookie(request, 'charityDecision', requestId, record.secretHash);
    const decision = record && record.purpose === 'charity_confirm' ? 'confirm' : 'dispute';
    if (record && !charityAuth.requireVerified(ctx, response, { allowFlagged: decision === 'dispute' })) return undefined;
    const confirmationGate = record && decision === 'confirm'
      ? await charityStepUp(request, response, record.signerAddress, record.proofId) : true;
    if (!confirmationGate) return undefined;
    const signature = await resolveSignature(response, record, body, { resumedByCookie, request, kind: 'charityDecision', requestId });
    const endDecision = () => clearXamanResumeCookie(request, response, 'charityDecision', requestId);
    if (!signature) return undefined;
    const loaded = await loadCharityProof(ctx, response, record.proofId);
    if (!loaded) return undefined;
    const { proof } = loaded;
    if (proof.status !== 'pending') {
      await deliveryStore.finishSignatureRequest(requestId, 'refused', now());
      endDecision();
      return sendJson(response, 409, { error: 'proof_not_pending', status: proof.status });
    }
    const escrow = await deliveryStore.getEscrow(proof.escrowId);

    let pkg = null;
    if (decision === 'confirm') {
      // The release memo records the deployed commit (RENDER_GIT_COMMIT); without it no
      // honest release package can be prepared, so refuse before using the signature.
      if (!(typeof codeHash === 'string' && CODE_HASH_RE.test(codeHash))) {
        return sendJson(response, 503, { error: 'release_preparation_unavailable' });
      }
      let facts;
      try {
        facts = await ledger.escrowFacts({ owner: escrow.owner, sequence: escrow.sequence });
      } catch {
        return sendJson(response, 502, { error: 'testnet_unavailable' });
      }
      if (!facts) {
        await deliveryStore.finishSignatureRequest(requestId, 'refused', now());
        endDecision();
        return sendJson(response, 409, { error: 'escrow_not_on_ledger' });
      }
      const trusted = new Set([...(vendorTrust.trustedReceivers || []), proof.receiverAddress]);
      const gate = vv.evaluateVendorReleaseGate({
        tier: vv.TIER_POD,
        proof: { bundle: proof.bundle, vendor_signature: proof.vendorSignature, receiver_signature: signature },
        escrow: facts,
        finisher: escrow.destination,
        codeHash,
        trust: { trustedReceivers: trusted },
        nowMs: now(),
      });
      if (!gate.release_authorized) {
        await deliveryStore.finishSignatureRequest(requestId, 'refused', now());
        endDecision();
      return sendJson(response, 409, { error: 'release_gate_refused', reason: gate.reason });
      }
      pkg = releasePackage(gate, escrow, proof, now());
    }
    const nowMs = now();
    if (decision === 'confirm' && confirmationGate !== true) {
      const kit = donorStore && typeof donorStore.getReleaseKit === 'function' ? await donorStore.getReleaseKit(escrow.condition) : null;
      const retainForRelease = Boolean(kit && !kit.supersededByEscrowId && !kit.charityHalf);
      if (!accountGate || typeof accountGate.consumeStepUp !== 'function') {
        return sendJson(response, 503, { error: 'account_security_unavailable' });
      }
      if (!(await accountGate.consumeStepUp(response, confirmationGate, { retainForRelease }))) return undefined;
    }
    if (!(await deliveryStore.finishSignatureRequest(requestId, 'signed', nowMs))) { endDecision(); return sendJson(response, 409, { error: 'signature_request_used' }); }
    const result = await deliveryStore.decideProof(proof.id, {
      decision,
      statement: record.statement,
      signature,
      decidedBy: proof.receiverAddress,
      disputeReason: record.disputeReason,
      releasePackage: pkg,
    }, nowMs);
    if (result.conflict) { endDecision(); return sendJson(response, 409, { error: result.conflict }); }
    if (pushNotifier && escrow) {
      await pushNotifier.notify({ eventType: decision === 'confirm' ? 'vendor_delivery_confirmed' : 'vendor_delivery_disputed', resourceId: proof.id, role: 'vendor', address: escrow.destination });
    }
    clearXamanResumeCookie(request, response, 'charityDecision', requestId);
    const need = await portalStore.getNeed(proof.needId);
    return sendJson(response, 200, {
      network: NETWORK,
      decision,
      proof: delivery.presentProof(result, { nowMs }),
      timeline: delivery.giftTimeline({ need, escrow, proof: result, nowMs }),
    });
  }

  // ------------------------------------------------------------- dispatch

  const POSTS = [
    [ROUTES.link, handleLink],
    [ROUTES.check, handleCheck],
    [ROUTES.proofs, handleProofStart],
    [ROUTES.vendorFinish, handleVendorFinish],
    [ROUTES.decision, handleDecisionStart],
    [ROUTES.charityFinish, handleCharityFinish],
  ];

  async function handleDeliveries(request, response, url) {
    const path = url.pathname;
    try {
      if (path === '/v1/charity/deliveries') {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        await handleCharityList(request, response);
        return true;
      }
      if (path === '/v1/charity/records' || path === '/v1/charity/records.csv') {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        await handleCharityRecords(request, response, url);
        return true;
      }
      let m = ROUTES.need.exec(path);
      if (m) {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        await handleNeedRead(response, m[1].toLowerCase());
        return true;
      }
      m = ROUTES.candidates.exec(path);
      if (m) {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        await handleCandidates(response, m[1].toLowerCase());
        return true;
      }
      m = ROUTES.vendorAccount.exec(path);
      if (m) {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        await handleVendorAccount(response, m[1].toLowerCase());
        return true;
      }
      for (const [re, handler] of POSTS) {
        m = re.exec(path);
        if (!m) continue;
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        await handler(request, response, m[1].toLowerCase());
        return true;
      }
    } catch (error) {
      if (error && error.name === 'JsonDepthError') throw error;
      console.error('Delivery request failed.');
      if (!response.headersSent) sendJson(response, 503, { error: 'delivery_unavailable' });
      return true;
    }
    return false;
  }
  // Helpers the donor routes reuse, so gifts are linked and shown exactly one way.
  handleDeliveries.shared = { loadNeed, linkFromLedger, giftsFor, ledgerAllowed, readObjectBody, methodNotAllowed, charityWallet };
  return handleDeliveries;
}

module.exports = { createDeliveryRoutes, appendSetCookie, DELIVERY_LABELS: LABELS };
