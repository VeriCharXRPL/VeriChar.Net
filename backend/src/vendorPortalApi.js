'use strict';

/**
 * Blue-Collar Vendor Portal v2 routes (Testnet), mounted by api.js.
 *
 * Vendor (FULL vendor account session — passcode + 2-step — in X-VeriChar-Account-Session;
 * the vendor is the signed-in account's address and sees ONLY gifts whose escrow Destination
 * is that address):
 *   GET   /v1/vendor/profile                       catalog, travel radius, website, payout method, partner track
 *   PUT   /v1/vendor/profile                       replace (unsent fields reset to defaults)
 *   PATCH /v1/vendor/profile                       update only the fields sent
 *   GET   /v1/vendor/analytics                     plain-English numbers for this vendor only
 *   GET   /v1/vendor/earnings                      released orders and yearly totals (?year= or ?taxYear=, limit, cursor, format=json|csv)
 *   GET   /v1/vendor/earnings.csv                  full-year CSV bookkeeping export
 *   GET   /v1/vendor/shipments                     this vendor's carrier shipments
 *   POST  /v1/vendor/shipments/:escrowId           attach { carrier, trackingNumber, freight? }
 *                                                  carrier: ups|usps|fedex|fedex_freight|ups_freight|dhl|
 *                                                  amazon_logistics|ltl_freight; freight (freight / LTL carriers
 *                                                  only): { billOfLading?, liftgateRequired?, palletCount? }
 *   POST  /v1/vendor/shipments/:escrowId/verify    ask the carrier (injected carrier verifier)
 *   POST  /v1/vendor/shipments/:escrowId/delay     flag a shipped, unconfirmed order delayed_in_transit
 *                                                  { reason, trackingUpdate?, carrierNote? }
 * Carrier adapter (CARRIER_WEBHOOK_SECRET; fail closed without it):
 *   POST  /v1/shipping/carrier-events              { carrier, trackingNumber, status, deliveredAt?, events? }
 *     Headers: X-VeriChar-Timestamp (Unix seconds or ISO-8601 with zone, within +/-300 s of the server
 *     clock) and X-VeriChar-Carrier-Signature = sha256=HMAC-SHA256(secret, "<timestamp>.<canonical JSON body>").
 *     503 carrier_webhook_closed (no secret) | 401 invalid_signature (missing/bad signature or timestamp
 *     header; tampering with the timestamp or body breaks the signature) | 401 timestamp_expired (older than
 *     300 s) | 401 timestamp_in_future (more than 300 s ahead) | 409 webhook_replay (this exact signed
 *     request was already accepted; send a new timestamp + signature to retry) | 503 webhook_replay_guard_full.
 * Charity session:
 *   GET   /v1/charity/delivery-notifications       carrier-delivered notices for the charity's gifts
 *   POST  /v1/charity/delivery-notifications/:id/seen
 *
 * When the carrier reports "delivered" (with its delivery time) ONE notification per gift is
 * queued so the charity is asked to check the delivery. It never releases anything: the payout
 * still needs the charity's own confirmation (green slider + step-up, deliveryApi.js) and the
 * vendor's own release engine (EscrowFinish). Tracking data never appears on public, need,
 * donor, or shelter endpoints; charities and enterprise funders see only the last 4 characters.
 * VeriChar holds no funds and no fiat, and charges no fee.
 */

const { NETWORK } = require('./config');
const xrpl = require('xrpl');
const earnings = require('./earningsExport');
const { assertNoSecretKeys } = require('./auditMemo');
const shipping = require('./shippingTracking');
const delivery = require('./deliveryConfirmation');
const vendorProfile = require('./vendorProfile');
const { summarizeVendor } = require('./vendorAnalytics');
const { recordProtocolCounter } = require('./monitoring');
const { shippingSnapshotOf } = require('./shippingTiers');
const rolloverPrompt = require('./rolloverPrompt');
const { normalizeName } = require('./publicRegistryCheck');

// DoS safety cap on the distinct names screened for one profile save. Past the cap the save is
// refused (fail closed); names are never silently skipped.
const MAX_PROFILE_SCREEN_NAMES = 200;

const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';
const ROUTES = {
  attach: new RegExp(`^/v1/vendor/shipments/(${UUID})$`, 'i'),
  verify: new RegExp(`^/v1/vendor/shipments/(${UUID})/verify$`, 'i'),
  delay: new RegExp(`^/v1/vendor/shipments/(${UUID})/delay$`, 'i'),
  seen: new RegExp(`^/v1/charity/delivery-notifications/(${UUID})/seen$`, 'i'),
};
const VENDOR_SCAN_LIMIT = 5000;

const LABELS = Object.freeze({
  custody: 'VeriChar never holds your money, fiat, keys, or the release secret, and charges no fee. Each gift stays locked on the XRP Ledger until it is paid to you or returned to the donor.',
  payout: 'Bank deposit and PayPal work through your own off-ramp provider, with no crypto needed on your side. Keeping XRP in your own wallet is optional.',
  carrier: 'A carrier "delivered" scan asks the charity to check the delivery. It never pays out by itself: the charity still confirms with its slider and a quick passcode or 2-step check.',
});

function createVendorPortalRoutes({
  sendJson,
  readBody,
  deliveryStore,
  vendorStore,
  portalStore,
  charityAuth,
  requireRoleSession,
  donorStore = null,
  veriproStore = null,
  resolveCharity = null,
  carrierVerifier = null,
  carrierWebhookSecret = null,
  screeningGate = null,
  screeningRequired = false,
  lookupVendorNames = null,
  now = Date.now,
}) {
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

  /** The signed-in vendor's address, or null after answering (401/403). */
  async function vendorAddress(request, response) {
    const ctx = await requireRoleSession(request, response, { role: 'vendor' });
    return ctx ? ctx.account.address : null;
  }

  /** A gift (escrow) paying this vendor; 404 for anyone else's gift (nothing is revealed). */
  async function ownGift(response, escrowId, address) {
    const escrow = await deliveryStore.getEscrow(escrowId.toLowerCase());
    if (!escrow || escrow.destination !== address) {
      sendJson(response, 404, { error: 'gift_not_found' });
      return null;
    }
    return escrow;
  }

  function shippingError(response, error, status = 400) {
    if (error instanceof shipping.ShippingError) return sendJson(response, status, { error: error.code, message: error.message });
    throw error;
  }

  // ------------------------------------------------------------------ profile

  async function handleProfile(request, response) {
    if (!['GET', 'PUT', 'PATCH'].includes(request.method)) return methodNotAllowed(response, 'GET, PUT, PATCH');
    const address = await vendorAddress(request, response);
    if (!address) return undefined;
    const current = await vendorStore.getProfile(address);
    if (request.method === 'GET') {
      return sendJson(response, 200, { network: NETWORK, profile: vendorProfile.presentProfile(address, current), payoutMethods: vendorProfile.PAYOUT_METHODS.map((m) => ({ code: m, label: vendorProfile.PAYOUT_LABELS[m] })), labels: LABELS });
    }
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    let next;
    try {
      next = vendorProfile.applyProfileUpdate(current, body, { partial: request.method === 'PATCH' });
    } catch (error) {
      if (error instanceof vendorProfile.VendorProfileError) return sendJson(response, 400, { error: error.code, field: error.field });
      throw error;
    }
    // Live OFAC / SAM.gov screening, fail closed, before any profile write (migration 032 partner tracks).
    const screened = await screenProfileWrite(response, address, body, next, current);
    if (!screened) return undefined;
    const saved = await vendorStore.saveProfile(address, next, now());
    return sendJson(response, 200, { network: NETWORK, profile: vendorProfile.presentProfile(address, saved), labels: LABELS });
  }

  /**
   * Fail-closed screening for profile writes:
   *   - no gate configured: allowed only where screening is off (Testnet without a database);
   *     when screeningRequired (a database, or Mainnet) a missing gate refuses with 503;
   *   - the vendor's wallet address is checked against OFAC SDN on EVERY profile save, including
   *     a local vendor with no known name (address-only check: datasets fresh + OFAC address);
   *   - names screened on SAM.gov Exclusions (with the datasets' freshness and the wallet on
   *     OFAC SDN): the business name sent, the business name already stored (so a partner
   *     cannot switch to local_vendor and clear its business name in one request to slip past
   *     screening), plus every vendor name a charity listed for this address on a need;
   *   - every distinct normalized name is screened; more than MAX_PROFILE_SCREEN_NAMES distinct
   *     names refuses the save (503) instead of skipping any;
   *   - a freight / carrier or national retail partner with no name to screen is refused (503,
   *     reason business_name_required).
   */
  async function screenProfileWrite(response, address, body, next, current) {
    const partnerWrite = next.partnerType !== 'local_vendor';
    if (!screeningGate || typeof screeningGate.check !== 'function') {
      if (!screeningRequired) {
        // Screening is off on this deployment (Testnet without a database).
        return true;
      }
      sendJson(response, 503, { error: 'screening_unavailable' });
      return false;
    }
    const refuse = (result) => {
      const status = (result && result.status) || 503;
      sendJson(response, status, {
        error: (result && result.error) || 'screening_unavailable',
        ...(result && result.datasets ? { datasets: result.datasets } : {}),
        ...(result && result.list ? { list: result.list } : {}),
      });
      return false;
    };
    const names = [];
    const seen = new Set();
    const add = (n) => {
      if (typeof n !== 'string' || !n.trim()) return;
      const key = normalizeName(n) || n.trim().toLowerCase();
      if (seen.has(key)) return;
      seen.add(key);
      names.push(n.trim());
    };
    add(current && current.businessName);
    add(next.businessName);
    if (typeof lookupVendorNames === 'function') {
      try {
        for (const n of (await lookupVendorNames(address)) || []) add(n);
      } catch {
        return refuse(null);
      }
    }
    if (names.length > MAX_PROFILE_SCREEN_NAMES) {
      sendJson(response, 503, { error: 'screening_unavailable', reason: 'too_many_screening_names' });
      return false;
    }
    if (!names.length) {
      // No name to screen: still check the wallet address on OFAC SDN (and list freshness).
      let wallet;
      try {
        wallet = await screeningGate.check({ vendorAddress: address, addressOnly: true });
      } catch {
        wallet = null;
      }
      if (!wallet || !wallet.ok) return refuse(wallet);
      if (partnerWrite) {
        sendJson(response, 503, { error: 'screening_unavailable', datasets: ['sam_exclusions'], reason: 'business_name_required' });
        return false;
      }
      return true;
    }
    for (const name of names) {
      let result;
      try {
        result = await screeningGate.check({ vendorAddress: address, vendorName: name });
      } catch {
        result = null;
      }
      if (result && result.ok) continue;
      return refuse(result);
    }
    return true;
  }

  // ------------------------------------------------------------------ analytics

  async function handleAnalytics(request, response) {
    if (request.method !== 'GET') return methodNotAllowed(response, 'GET');
    const address = await vendorAddress(request, response);
    if (!address) return undefined;
    const nowMs = now();
    await deliveryStore.expireProofs(nowMs);
    const escrows = await deliveryStore.listEscrowsByDestination(address, { limit: VENDOR_SCAN_LIMIT });
    const proofs = escrows.length ? await deliveryStore.listProofsForEscrows(escrows.map((e) => e.id)) : [];
    return sendJson(response, 200, { network: NETWORK, analytics: summarizeVendor({ vendorAddress: address, escrows, proofs, nowMs }), generatedAt: new Date(nowMs).toISOString() });
  }


  const cutoffFor = (escrow, nowMs) => {
    const snap = shippingSnapshotOf(escrow);
    return { ...delivery.shipmentCutoffStatus(escrow.cancelAfter, nowMs, snap.shippingCutoffSeconds), shippingTier: snap.shippingTier };
  };

  /** Proofs for these escrows, keyed by escrow id (the charity's confirmed / disputed decision). */
  async function proofsByEscrow(escrowIds) {
    const proofs = escrowIds.length ? await deliveryStore.listProofsForEscrows(escrowIds) : [];
    const map = new Map();
    for (const p of proofs) {
      const prev = map.get(p.escrowId);
      if (!prev || p.status === 'confirmed' || (p.status === 'disputed' && prev.status !== 'confirmed')) map.set(p.escrowId, p);
    }
    return map;
  }

  /** Has a replacement escrow been prepared or linked through the donor rollover route? */
  async function rolloverSubmittedFor(escrows) {
    const needIds = [...new Set(escrows.map((e) => e.needId))];
    const events = needIds.length ? await deliveryStore.listEvents(needIds) : [];
    const ids = new Set();
    for (const ev of events) {
      if (ev.action === 'escrow_rollover_prepared' && ev.details && ev.details.rolledOverFromEscrowId) ids.add(ev.details.rolledOverFromEscrowId);
    }
    return ids;
  }

  function transitView(escrow, shipment, proof, submitted, nowMs) {
    const snap = shippingSnapshotOf(escrow);
    return {
      shippingTier: snap.shippingTier,
      shippingCutoffSeconds: snap.shippingCutoffSeconds,
      delay: rolloverPrompt.presentDelay(shipment),
      rolloverPrompt: rolloverPrompt.evaluateRolloverPrompt({
        escrow,
        shipment,
        charityConfirmed: Boolean(proof && proof.status === 'confirmed'),
        nowMs,
        rolloverSubmitted: submitted.has(escrow.id),
      }),
    };
  }

  // ------------------------------------------------------------------ shipments

  async function handleShipmentList(request, response) {
    if (request.method !== 'GET') return methodNotAllowed(response, 'GET');
    const address = await vendorAddress(request, response);
    if (!address) return undefined;
    const nowMs = now();
    const escrows = await deliveryStore.listEscrowsByDestination(address, { limit: VENDOR_SCAN_LIMIT });
    const escrowById = new Map(escrows.map((e) => [e.id, e]));
    const shipments = await vendorStore.listShipmentsForEscrows(escrows.map((e) => e.id));
    const shipmentByEscrow = new Map(shipments.map((x) => [x.escrowId, x]));
    const proofs = await proofsByEscrow(escrows.map((e) => e.id));
    const submitted = await rolloverSubmittedFor(escrows);
    const escrowCutoffs = {};
    const escrowTransit = {};
    for (const e of escrows) {
      if (e.status === 'funded' && Number.isInteger(e.cancelAfter)) {
        escrowCutoffs[e.id] = cutoffFor(e, nowMs);
        escrowTransit[e.id] = transitView(e, shipmentByEscrow.get(e.id) || null, proofs.get(e.id), submitted, nowMs);
      }
    }
    return sendJson(response, 200, {
      network: NETWORK,
      serverNowRipple: delivery.shipmentCutoffStatus(0, nowMs).serverNowRipple,
      shipments: shipments
        .filter((s) => s.vendorAddress === address)
        .map((s) => {
          const presented = shipping.presentShipmentForVendor(s);
          const esc = escrowById.get(s.escrowId);
          if (!esc || !Number.isInteger(esc.cancelAfter)) return { ...presented, delay: rolloverPrompt.presentDelay(s) };
          return {
            ...presented,
            shipmentCutoff: cutoffFor(esc, nowMs),
            ...transitView(esc, s, proofs.get(esc.id), submitted, nowMs),
          };
        }),
      escrowCutoffs,
      escrowTransit,
      carriers: shipping.CARRIERS.map((c) => ({ code: c, label: shipping.CARRIER_LABELS[c] })),
      labels: LABELS,
    });
  }

  async function handleAttach(request, response, escrowId) {
    if (request.method !== 'POST') return methodNotAllowed(response, 'POST');
    const address = await vendorAddress(request, response);
    if (!address) return undefined;
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    const unknown = Object.keys(body).find((k) => !['carrier', 'trackingNumber', 'freight'].includes(k));
    if (unknown) return sendJson(response, 400, { error: 'unknown_field', field: unknown });
    let tracking;
    let freight;
    try {
      tracking = shipping.validateTracking(body.carrier, body.trackingNumber);
      freight = shipping.normalizeFreightDetails(tracking.carrier, body.freight);
    } catch (error) {
      if (error instanceof shipping.ShippingError && error.code === 'unknown_field') {
        return sendJson(response, 400, { error: 'unknown_field', field: String(error.message).replace(/^Unknown freight field: /, '').replace(/\.$/, '') });
      }
      return shippingError(response, error);
    }
    const escrow = await ownGift(response, escrowId, address);
    if (!escrow) return undefined;
    if (escrow.status !== 'funded') return sendJson(response, 409, { error: 'gift_closed', status: escrow.status });
    const nowMs = now();
    const cutoff = cutoffFor(escrow, nowMs);
    if (cutoff.blocked) {
      recordProtocolCounter('shipping_cutoff_reached');
      return sendJson(response, 409, {
        error: 'shipment_window_too_close',
        remainingSeconds: cutoff.remainingSeconds,
        cutoffSeconds: cutoff.cutoffSeconds,
        shippingCutoffRemainingSec: cutoff.shippingCutoffRemainingSec,
        shipBySecondsRemaining: cutoff.shipBySecondsRemaining,
        serverNowRipple: cutoff.serverNowRipple,
      });
    }
    const result = await vendorStore.attachShipment({ escrowId: escrow.id, needId: escrow.needId, vendorAddress: address, ...tracking, freight }, nowMs);
    if (result.conflict === 'tracking_number_in_use') {
      return sendJson(response, 409, { error: 'tracking_number_in_use', message: 'That carrier tracking number is already attached to another gift.' });
    }
    if (result.conflict) return sendJson(response, 409, { error: result.conflict });
    return sendJson(response, 201, { network: NETWORK, shipment: shipping.presentShipmentForVendor(result.shipment), shipmentCutoff: cutoff, labels: LABELS });
  }

  /**
   * POST /v1/vendor/shipments/:escrowId/delay
   * The vendor flags an attached (shipped), not yet delivered or confirmed shipment as
   * delayed_in_transit with a short reason and an optional tracking update / carrier note.
   * This cannot pause the escrow's CancelAfter; it surfaces the delay and the zero-custody
   * rollover prompt to the vendor, charity, and donor.
   */
  async function handleDelay(request, response, escrowId) {
    if (request.method !== 'POST') return methodNotAllowed(response, 'POST');
    const address = await vendorAddress(request, response);
    if (!address) return undefined;
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    let input;
    try {
      input = rolloverPrompt.validateDelayInput(body);
    } catch (error) {
      if (error instanceof rolloverPrompt.DelayError) {
        return sendJson(response, 400, { error: error.code, ...(error.field ? { field: error.field } : {}) });
      }
      throw error;
    }
    const escrow = await ownGift(response, escrowId, address);
    if (!escrow) return undefined;
    const shipment = await vendorStore.getShipment(escrow.id);
    const proof = (await proofsByEscrow([escrow.id])).get(escrow.id) || null;
    const eligible = rolloverPrompt.delayEligibility({ escrow, shipment, proof });
    if (!eligible.ok) {
      return sendJson(response, eligible.status, {
        error: eligible.error,
        ...(eligible.escrowStatus ? { status: eligible.escrowStatus } : {}),
      });
    }
    const nowMs = now();
    const result = await vendorStore.markShipmentDelayed(escrow.id, input, nowMs);
    if (!result) return sendJson(response, 404, { error: 'shipment_not_found' });
    if (result.conflict) return sendJson(response, 409, { error: result.conflict });
    if (result.firstFlag) recordProtocolCounter('shipment_delayed_in_transit');
    try {
      await deliveryStore.logNeedEvent(escrow.needId, 'shipment_delayed_in_transit', address, 'wallet', {
        escrowId: escrow.id,
        reason: input.reason,
      }, nowMs);
    } catch {
      // The flag itself is stored; an audit-log failure must not undo it.
    }
    const submitted = await rolloverSubmittedFor([escrow]);
    const transit = transitView(escrow, result.shipment, proof, submitted, nowMs);
    if (transit.rolloverPrompt.needsRolloverPrompt) recordProtocolCounter('rollover_prompt_triggered');
    return sendJson(response, 200, {
      network: NETWORK,
      shipment: { ...shipping.presentShipmentForVendor(result.shipment), delay: transit.delay },
      delay: transit.delay,
      rolloverPrompt: transit.rolloverPrompt,
      shipmentCutoff: cutoffFor(escrow, nowMs),
      shippingTier: transit.shippingTier,
      shippingCutoffSeconds: transit.shippingCutoffSeconds,
      labels: LABELS,
    });
  }

  async function applyCarrierUpdate(response, escrowId, report, source) {
    let update;
    try {
      update = shipping.parseCarrierUpdate(report, { nowMs: now() });
    } catch (error) {
      return { error };
    }
    const result = await vendorStore.recordCarrierUpdate(escrowId, { ...update, source }, now());
    return { result };
  }

  async function handleVerify(request, response, escrowId) {
    if (request.method !== 'POST') return methodNotAllowed(response, 'POST');
    const address = await vendorAddress(request, response);
    if (!address) return undefined;
    const escrow = await ownGift(response, escrowId, address);
    if (!escrow) return undefined;
    const shipment = await vendorStore.getShipment(escrow.id);
    if (!shipment) return sendJson(response, 404, { error: 'shipment_not_found' });
    if (!carrierVerifier || typeof carrierVerifier.track !== 'function') {
      return sendJson(response, 503, { error: 'carrier_verification_unavailable', note: 'Carrier lookups are not configured on this deployment.' });
    }
    let report;
    try {
      report = await carrierVerifier.track({ carrier: shipment.carrier, trackingNumber: shipment.trackingNumber });
    } catch {
      return sendJson(response, 502, { error: 'carrier_unavailable' });
    }
    const { error, result } = await applyCarrierUpdate(response, escrow.id, report, 'carrier_verifier');
    if (error) {
      if (error instanceof shipping.ShippingError) return sendJson(response, 502, { error: 'carrier_response_invalid', reason: error.code });
      throw error;
    }
    if (!result) return sendJson(response, 404, { error: 'shipment_not_found' });
    if (result.conflict) return sendJson(response, 409, { error: result.conflict, shipment: shipping.presentShipmentForVendor(result.shipment) });
    return sendJson(response, 200, {
      network: NETWORK,
      shipment: shipping.presentShipmentForVendor(result.shipment),
      charityNotified: Boolean(result.notification),
      notificationQueuedNow: result.queuedNow,
      releasedAutomatically: false,
      labels: LABELS,
    });
  }

  async function handleCarrierWebhook(request, response) {
    if (request.method !== 'POST') return methodNotAllowed(response, 'POST');
    if (typeof carrierWebhookSecret !== 'string' || carrierWebhookSecret.length < 32) {
      request.resume();
      return sendJson(response, 503, { error: 'carrier_webhook_closed' });
    }
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    const signature = request.headers['x-verichar-carrier-signature'];
    const timestamp = request.headers['x-verichar-timestamp'];
    if (!shipping.verifyWebhookSignature(carrierWebhookSecret, body, signature, timestamp)) {
      return sendJson(response, 401, { error: 'invalid_signature' });
    }
    // Signature is valid, so the timestamp is exactly what the carrier adapter signed.
    const freshness = shipping.webhookTimestampStatus(timestamp, now());
    if (freshness === 'stale') return sendJson(response, 401, { error: 'timestamp_expired' });
    if (freshness !== 'ok') return sendJson(response, 401, { error: freshness === 'future' ? 'timestamp_in_future' : 'invalid_signature' });
    const unknown = Object.keys(body).find((k) => !['carrier', 'trackingNumber', 'status', 'deliveredAt', 'events'].includes(k));
    if (unknown) return sendJson(response, 400, { error: 'unknown_field', field: unknown });
    let tracking;
    let update;
    try {
      tracking = shipping.validateTracking(body.carrier, body.trackingNumber);
      update = shipping.parseCarrierUpdate({ status: body.status, deliveredAt: body.deliveredAt, events: body.events }, { nowMs: now() });
    } catch (error) {
      return shippingError(response, error);
    }
    // Accept each signed request once inside its window (fail closed if the guard cannot hold it).
    const claim = await vendorStore.claimWebhookReplay(shipping.webhookReplayKey(signature), { nowMs: now(), ttlMs: shipping.WEBHOOK_REPLAY_TTL_MS });
    if (claim === 'replay') return sendJson(response, 409, { error: 'webhook_replay' });
    if (claim !== 'claimed') return sendJson(response, 503, { error: 'webhook_replay_guard_full' });
    const matches = await vendorStore.findShipmentsByTracking(tracking.carrier, tracking.trackingNumber);
    let updated = 0;
    let queued = 0;
    let conflicts = 0;
    for (const s of matches) {
      const r = await vendorStore.recordCarrierUpdate(s.escrowId, { ...update, source: 'carrier_webhook' }, now());
      if (!r) continue;
      if (r.conflict) { conflicts += 1; continue; }
      updated += 1;
      if (r.queuedNow) queued += 1;
    }
    // Counts only: the adapter learns nothing about gifts, needs, charities, or vendors.
    return sendJson(response, 200, { received: true, matched: matches.length, updated, conflicts, notificationsQueued: queued });
  }

  // ------------------------------------------------------------------ charity

  async function charityNeeds(request, response) {
    const ctx = await charityAuth.requireSession(request, response);
    if (!ctx) return null;
    if (!charityAuth.requireVerified(ctx, response, { allowFlagged: true })) return null;
    const needs = (await portalStore.listNeedsForCharity(ctx.application.id)).filter((n) => n.status !== 'draft');
    return { ctx, needs };
  }

  async function handleNotifications(request, response) {
    if (request.method !== 'GET') return methodNotAllowed(response, 'GET');
    const loaded = await charityNeeds(request, response);
    if (!loaded) return undefined;
    const byId = new Map(loaded.needs.map((n) => [n.id, n]));
    const notes = await vendorStore.listNotificationsForNeeds([...byId.keys()]);
    const shipments = new Map((await vendorStore.listShipmentsForEscrows(notes.map((n) => n.escrowId))).map((s) => [s.escrowId, s]));
    return sendJson(response, 200, {
      network: NETWORK,
      notifications: notes.map((n) => ({
        id: n.id,
        needId: n.needId,
        escrowId: n.escrowId,
        item: byId.get(n.needId) ? byId.get(n.needId).item : null,
        shipment: shipping.presentShipmentSummary(shipments.get(n.escrowId)),
        carrierDeliveredAt: n.carrierDeliveredAt,
        state: n.state,
        queuedAt: n.queuedAt,
        seenAt: n.seenAt,
        nextStep: 'Check the delivery, then slide to confirm it (or report a problem) in Deliveries.',
      })),
      labels: LABELS,
    });
  }

  async function handleSeen(request, response, id) {
    if (request.method !== 'POST') return methodNotAllowed(response, 'POST');
    const loaded = await charityNeeds(request, response);
    if (!loaded) return undefined;
    const n = await vendorStore.markNotificationSeen(id.toLowerCase(), loaded.needs.map((x) => x.id), now());
    if (!n) return sendJson(response, 404, { error: 'notification_not_found' });
    return sendJson(response, 200, { network: NETWORK, notification: { id: n.id, state: n.state, seenAt: n.seenAt } });
  }

  async function handleEarnings(request, response, url) {
    if (request.method !== 'GET') return methodNotAllowed(response, 'GET');
    // Vendor earnings use a full vendor account session only. Wallet (vcs_) sessions, including
    // VeriPro sessions, are never accepted here.
    const auth = request.headers.authorization;
    const custom = request.headers['x-verichar-account-session'];
    if ((typeof auth === 'string' && /^Bearer\s+vcs_/i.test(auth))
        || (typeof custom === 'string' && custom.trim().startsWith('vcs_'))
        || request.headers['x-charity-session'] !== undefined) {
      return sendJson(response, 401, { error: 'vendor_account_session_required' });
    }
    if (NETWORK !== 'testnet') return sendJson(response, 403, { error: 'testnet_only' });
    const ctx = await requireRoleSession(request, response, { role: 'vendor' });
    if (!ctx) return undefined;
    if (!ctx.session || ctx.session.passcodeOk !== true || ctx.session.secondFactorOk !== true) {
      return sendJson(response, 403, { error: 'second_factor_required' });
    }
    if (!ctx.account || ctx.account.role !== 'vendor') {
      return sendJson(response, 403, { error: 'account_mismatch', expectedRole: 'vendor' });
    }
    const address = ctx.account.address;
    if (typeof address !== 'string' || !xrpl.isValidClassicAddress(address)) {
      return sendJson(response, 403, { error: 'wallet_link_required' });
    }
    try {
      const nowMs = now();
      const q = earnings.parseEarningsQuery(url.searchParams, {
        nowMs, scope: 'verichar', forceCsv: url.pathname === '/v1/vendor/earnings.csv',
      });
      if (!donorStore || typeof donorStore.listReleasedEarnings !== 'function') {
        return sendJson(response, 503, { error: 'vendor_earnings_unavailable' });
      }
      const page = await donorStore.listReleasedEarnings({
        destination: address,
        year: q.year,
        limit: q.limit,
        cursor: q.cursor,
        all: q.all,
        scope: 'verichar',
        sources: { deliveryStore, portalStore, veriproStore, resolveCharity },
      });
      const report = earnings.earningsResponse(page, { year: q.year, vendorAddress: address, network: NETWORK, scope: 'verichar', nowMs });
      if (q.format === 'csv') {
        const body = earnings.earningsCsv(report);
        response.writeHead(200, {
          'content-type': 'text/csv; charset=utf-8',
          'content-disposition': 'attachment; filename="verichar-vendor-earnings-' + q.year + '.csv"',
          'content-length': Buffer.byteLength(body),
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
        });
        response.end(body);
        return undefined;
      }
      return sendJson(response, 200, report);
    } catch (error) {
      if (error instanceof earnings.EarningsError) {
        return sendJson(response, error.status, { error: error.code, field: error.field });
      }
      console.error('Vendor earnings request failed.');
      if (!response.headersSent) return sendJson(response, 503, { error: 'vendor_earnings_unavailable' });
      return undefined;
    }
  }

  /** Returns true when the request was answered here. */
  async function handle(request, response, url) {
    const p = url.pathname;
    if (p === '/v1/vendor/profile') return await handleProfile(request, response), true;
    if (p === '/v1/vendor/analytics') return await handleAnalytics(request, response), true;
    if (p === '/v1/vendor/earnings' || p === '/v1/vendor/earnings.csv') return await handleEarnings(request, response, url), true;
    if (p === '/v1/vendor/shipments') return await handleShipmentList(request, response), true;
    let m = ROUTES.attach.exec(p);
    if (m) return await handleAttach(request, response, m[1]), true;
    m = ROUTES.verify.exec(p);
    if (m) return await handleVerify(request, response, m[1]), true;
    m = ROUTES.delay.exec(p);
    if (m) return await handleDelay(request, response, m[1]), true;
    if (p === '/v1/shipping/carrier-events') return await handleCarrierWebhook(request, response), true;
    if (p === '/v1/charity/delivery-notifications') return await handleNotifications(request, response), true;
    m = ROUTES.seen.exec(p);
    if (m) return await handleSeen(request, response, m[1]), true;
    return false;
  }
  return handle;
}

module.exports = { createVendorPortalRoutes, LABELS };
