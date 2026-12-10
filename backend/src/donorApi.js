'use strict';

/**
 * Donor side of the Charity Portal (Testnet). Non-custodial: VeriChar prepares unsigned
 * transactions; the donor's own wallet signs them. VeriChar never signs, never submits,
 * and never holds funds, keys, or the release secret. The compliance_closed doors in
 * compliance.js are unchanged: VeriChar accepts no donation and submits no transaction.
 *
 * The release lock is made on the donor's own device (whitepaper v0.9; releaseKit.js):
 * the donor's browser makes the PREIMAGE-SHA-256 condition and fulfillment, seals the
 * fulfillment, splits the sealing key 2-of-2, and encrypts each share to one independent
 * oracle's public key. This API receives only the condition and those sealed, encrypted
 * parts; it checks their public shape and stores them for the oracles. It never receives a
 * preimage, a fulfillment, a sealing key, or a readable share, and it cannot open the kit.
 *
 * Public:
 *   GET  /v1/donor/needs                       open needs, gift tags, and the two oracles' public keys
 *   POST /v1/donor/needs/:needId/gifts         start a gift { method, account?, condition, sealedEnvelope, oracleShares }
 *   POST /v1/donor/gifts/:requestId/finish     link it once the ledger shows it { txHash? }
 *   GET  /v1/donor/gifts?account=r...          "my gifts": timelines and refund packages
 *   POST /v1/donor/escrows/:escrowId/refund-xaman   Xaman sign request for an EscrowCancel
 *   GET  /v1/custody/release-kits/:condition   a gift's sealed release kit, for the oracles (public;
 *                                              it opens only with both oracles' private keys)
 * Retired (stage 5 release condition pool):
 *   GET  /v1/custody/conditions                pool history, counts only (custody:conditions scope)
 *   POST /v1/custody/conditions                410 release_condition_pool_retired
 *
 * A gift becomes a linked gift only when the validated ledger shows an EscrowCreate that
 * matches the need (its tag, vendor, amount, refund terms) and carries the condition the
 * donor's device registered. Nothing a browser or Xaman reports is trusted on its own.
 */

const { randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const { presentNeed } = require('./charityPortal');
const { createSlidingWindow } = require('./securityHeaders');
const gifts = require('./donorGifts');
const { checkReleaseKitShape, CONDITION_RE } = require('./releaseKit');

const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';
const ROUTES = {
  start: new RegExp(`^/v1/donor/needs/(${UUID})/gifts$`, 'i'),
  finish: new RegExp(`^/v1/donor/gifts/(${UUID})/finish$`, 'i'),
  refundXaman: new RegExp(`^/v1/donor/escrows/(${UUID})/refund-xaman$`, 'i'),
  releaseKit: /^\/v1\/custody\/release-kits\/([0-9A-Fa-f]{78})$/,
};
const START_FIELDS = ['method', 'account', 'condition', 'sealedEnvelope', 'oracleShares'];
const TX_HASH_RE = /^[0-9A-Fa-f]{64}$/;
const STARTS_PER_MINUTE = 20;
// A manual transaction can be included until LastLedgerSequence; at 3-5 seconds per
// validated ledger, 250 ledgers is roughly 12-21 minutes, so the hold covers 25 minutes.
const MANUAL_RESERVATION_SECONDS = 25 * 60;

const LABELS = Object.freeze({
  network: 'XRPL Testnet only. Mainnet is disabled. Testnet XRP has no value.',
  custody: 'You give from your own wallet. VeriChar never holds your XRP, your keys, or the release secret.',
  lock: 'Your device makes this gift\'s release lock. Its secret is sealed and split between two independent oracles before anything is sent. VeriChar never sees it.',
  how: 'Your gift is locked on the XRP Ledger, payable only to the named vendor. It is paid out only after the vendor proves delivery and the charity confirms it. If not, you can take it back once the refund window opens.',
  tag: 'Every need has its own gift tag (an XRPL destination tag). Your gift carries it, so it can match only this need.',
  tax: 'VeriChar issues no tax receipts. This is not an IRS determination.',
});

function createDonorRoutes({
  sendJson,
  readBody,
  authenticate,
  portalStore,
  deliveryStore,
  donorStore,
  resolveCharity,
  ledger,
  shared,
  xamanClient = null,
  now = Date.now,
  donorPortalUrl = 'https://verichar.net/donate',
  oracles = [],
}) {
  const oraclesReady = Array.isArray(oracles) && oracles.length === 2;
  const publicOracles = oraclesReady ? oracles.map((o) => ({ id: o.id, name: o.name, keyId: o.keyId, publicKeyJwk: o.publicKeyJwk })) : [];
  const starts = createSlidingWindow({ windowMs: 60_000, now, maxKeys: 1 });
  const { loadNeed, linkFromLedger, giftsFor, ledgerAllowed, readObjectBody, methodNotAllowed } = shared;

  const returnUrl = (params) => {
    const url = new URL(donorPortalUrl);
    for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
    return url.toString();
  };

  /** Need fields a donor sees (public listing data only). */
  function donorNeedView(need, charity, nowMs) {
    const view = presentNeed(need, { nowMs });
    return {
      id: view.id,
      item: view.item,
      quantity: view.quantity,
      unitPriceXrp: view.unitPriceXrp,
      totalXrp: view.totalXrp,
      totalDrops: view.totalDrops,
      description: view.description,
      destinationTag: view.destinationTag,
      vendor: { name: view.vendor.name, address: view.vendor.address },
      listingExpiresAt: view.listingExpiresAt,
      cancelAfterDays: view.cancelAfterDays,
      charity,
    };
  }

  async function handleNeeds(response) {
    const nowMs = now();
    const rows = await portalStore.listPublicNeeds({ nowMs });
    const escrows = await deliveryStore.listEscrowsForNeeds(rows.map((r) => r.id));
    const funded = new Set(escrows.filter((e) => e.status === 'funded' || e.status === 'released').map((e) => e.needId));
    return sendJson(response, 200, {
      network: 'testnet',
      giving: {
        xaman: Boolean(xamanClient),
        manual: true,
        available: oraclesReady,
        pausedReason: oraclesReady ? null : 'oracles_not_configured',
        releaseLock: 'made_on_donor_device',
        oracles: publicOracles,
      },
      needs: rows.map((row) => ({ ...donorNeedView(row, { id: row.charity.id, name: row.charity.name }, nowMs), funded: funded.has(row.id) })),
      labels: LABELS,
    });
  }

  async function handleStart(request, response, needId) {
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    if (Object.keys(body).some((k) => !START_FIELDS.includes(k))) return sendJson(response, 400, { error: 'unknown_field' });
    const { method } = body;
    const account = body.account === undefined || body.account === '' ? null : body.account;
    if (!['xaman', 'manual'].includes(method)) return sendJson(response, 400, { error: 'invalid_method' });
    if (account !== null && (typeof account !== 'string' || !xrpl.isValidClassicAddress(account))) return sendJson(response, 400, { error: 'invalid_account' });
    if (method === 'xaman' && !xamanClient) return sendJson(response, 503, { error: 'xaman_not_configured' });
    const condition = typeof body.condition === 'string' ? body.condition.toUpperCase() : '';
    if (!CONDITION_RE.test(condition)) return sendJson(response, 400, { error: 'invalid_condition' });
    if (!oraclesReady) return sendJson(response, 503, { error: 'oracles_not_configured' });
    const nowMs = now();
    const loaded = await loadNeed(needId);
    if (!loaded) return sendJson(response, 404, { error: 'need_not_found' });
    // The kit's public shape must name this gift and the two configured oracles. Its
    // secrets cannot be checked here (only the oracles can open them), and do not need to
    // be: an escrow whose kit is bad can never be finished, only refunded to the donor.
    let kitError;
    try {
      kitError = await checkReleaseKitShape({ sealedEnvelope: body.sealedEnvelope, oracleShares: body.oracleShares }, {
        condition, needId, destination: loaded.need.vendorAddress, destinationTag: loaded.need.destinationTag, amountDrops: String(loaded.need.totalDrops),
      }, oracles);
    } catch {
      kitError = 'release_kit_wrong_gift';
    }
    if (kitError) return sendJson(response, 400, { error: kitError });
    const publicRow = (await portalStore.listPublicNeeds({ nowMs, charityId: loaded.need.applicationId })).find((n) => n.id === needId);
    if (!publicRow) return sendJson(response, 409, { error: 'need_not_open' });
    if (account === loaded.need.vendorAddress) return sendJson(response, 400, { error: 'donor_is_vendor' });
    const live = (await deliveryStore.listEscrowsForNeeds([needId])).some((e) => e.status === 'funded' || e.status === 'released');
    if (live) return sendJson(response, 409, { error: 'need_already_funded' });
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
    const cancelAfter = xrpl.unixTimeToRippleTime(nowMs) + need.cancelAfterDays * 86400;
    const holdSeconds = method === 'manual' ? MANUAL_RESERVATION_SECONDS : gifts.RESERVATION_SECONDS;
    const started = await donorStore.startRequest({
      id: randomUUID(),
      needId,
      condition,
      sealedEnvelope: body.sealedEnvelope,
      oracleShares: body.oracleShares,
      destination: need.vendorAddress,
      destinationTag: need.destinationTag,
      amountDrops: String(need.totalDrops),
      cancelAfter,
      method,
      donorAccount: account,
      lastLedgerSequence,
      expiresAt: nowMs + holdSeconds * 1000,
    }, nowMs);
    if (started.conflict) return sendJson(response, 409, { error: started.conflict });
    const tx = gifts.buildDonorEscrowCreate({ need, condition: started.condition, account, nowMs, lastLedgerSequence });
    await deliveryStore.logNeedEvent(needId, 'gift_requested', account || 'donor', 'donor',
      { requestId: started.id, method, destinationTag: need.destinationTag }, nowMs);
    const out = {
      network: 'testnet',
      gift: { id: started.id, method, needId, destinationTag: need.destinationTag, heldUntil: started.expiresAt, condition: started.condition },
      releaseKit: { url: `/v1/custody/release-kits/${started.condition}`, oracles: publicOracles.map((o) => ({ id: o.id, name: o.name, keyId: o.keyId })) },
      unsignedTx: tx,
      labels: LABELS,
    };
    if (method === 'xaman') {
      try {
        const created = await xamanClient.createPayload(gifts.xamanTxPayloadBody(tx, {
          returnUrl: returnUrl({ gift: started.id }),
          instruction: `Give ${need.quantity} × ${need.item} (XRPL Testnet). Locked for ${need.vendorName}, gift tag ${need.destinationTag}. Paid out only on confirmed delivery, or returned to you after the refund window.`.slice(0, 280),
          kind: 'donor_escrow_create',
        }));
        await donorStore.setPayload(started.id, created.uuid);
        out.xaman = { signUrl: created.signUrl, qrUrl: created.qrUrl, websocketUrl: created.websocketUrl };
      } catch {
        return sendJson(response, 503, { error: 'xaman_unavailable' });
      }
    }
    return sendJson(response, 201, out);
  }

  /** The EscrowCreate hash for a request: from Xaman's signed payload, or the donor. */
  async function txHashFor(reqRecord, body) {
    if (body.txHash !== undefined) {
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
    const meta = payload && payload.meta;
    if (!meta || meta.exists !== true || String(meta.uuid || '').toLowerCase() !== reqRecord.payloadUuid
      || !payload.payload || payload.payload.tx_type !== 'EscrowCreate') return { error: 'xaman_payload_mismatch', status: 409 };
    if (meta.resolved !== true) return { state: meta.expired === true ? 'expired' : 'waiting_for_signature' };
    if (meta.signed !== true) return { state: 'declined' };
    const txid = payload.response && payload.response.txid;
    if (typeof txid !== 'string' || !TX_HASH_RE.test(txid)) return { state: 'waiting_for_ledger' };
    return { hash: txid.toUpperCase() };
  }

  async function handleFinish(request, response, requestId) {
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    if (Object.keys(body).some((k) => k !== 'txHash')) return sendJson(response, 400, { error: 'unknown_field' });
    const reqRecord = await donorStore.getRequest(requestId);
    if (!reqRecord) return sendJson(response, 404, { error: 'gift_not_found' });
    if (reqRecord.status === 'linked') {
      return sendJson(response, 200, { network: 'testnet', state: 'linked', gift: { id: reqRecord.id, escrowId: reqRecord.escrowId, createTxHash: reqRecord.createTxHash, createTxUrl: gifts.explorerTx(reqRecord.createTxHash) } });
    }
    const found = await txHashFor(reqRecord, body);
    if (found.error) return sendJson(response, found.status, { error: found.error });
    if (found.state) return sendJson(response, 202, { network: 'testnet', state: found.state, heldUntil: reqRecord.expiresAt });
    if (!ledgerAllowed(response)) return undefined;
    let created;
    try {
      created = await ledger.readEscrowCreateTx(found.hash);
    } catch {
      return sendJson(response, 502, { error: 'testnet_unavailable' });
    }
    // Not validated yet (or not a successful EscrowCreate): the browser asks again shortly.
    if (!created) return sendJson(response, 202, { network: 'testnet', state: 'waiting_for_ledger', heldUntil: reqRecord.expiresAt });
    const loaded = await loadNeed(reqRecord.needId);
    if (!loaded) return sendJson(response, 404, { error: 'need_not_found' });
    const linked = await linkFromLedger(loaded, created.owner, created.sequence, { condition: reqRecord.condition });
    if (linked.status !== 201) {
      // escrow_not_found: already finished or cancelled, or the hash is not this gift.
      return sendJson(response, linked.status, { ...linked.body, createTxUrl: gifts.explorerTx(found.hash) });
    }
    await donorStore.markLinked(reqRecord.id, { escrowId: linked.escrow.id, createTxHash: linked.escrow.createTxHash, donorAccount: created.owner }, now());
    return sendJson(response, 201, {
      network: 'testnet',
      state: 'linked',
      gift: { id: reqRecord.id, escrowId: linked.escrow.id, createTxHash: linked.escrow.createTxHash, createTxUrl: gifts.explorerTx(linked.escrow.createTxHash) },
      escrow: linked.body.escrow,
    });
  }

  async function handleMyGifts(response, account) {
    if (typeof account !== 'string' || !xrpl.isValidClassicAddress(account)) return sendJson(response, 400, { error: 'invalid_account' });
    const nowMs = now();
    const escrows = await deliveryStore.listEscrowsByOwner(account);
    const needIds = [...new Set(escrows.map((e) => e.needId))];
    const needs = (await Promise.all(needIds.map((id) => portalStore.getNeed(id)))).filter(Boolean);
    const byNeed = await giftsFor(needs, nowMs, { includeRelease: false });
    const out = [];
    for (const need of needs) {
      const charity = await resolveCharity(need.applicationId);
      for (const g of byNeed.get(need.id) || []) {
        if (g.escrow.owner !== account) continue;
        out.push({
          need: donorNeedView(need, { id: need.applicationId, name: (charity && charity.public_name) || '' }, nowMs),
          escrow: g.view.escrow,
          proofStatus: g.proof ? g.proof.status : null,
          timeline: g.view.timeline,
          refund: gifts.refundPackage(g.escrow, nowMs),
        });
      }
    }
    out.sort((a, b) => Date.parse(b.escrow.linkedAt || 0) - Date.parse(a.escrow.linkedAt || 0));
    const pending = (await donorStore.listRequestsByAccount(account))
      .filter((r) => r.status === 'started' && Date.parse(r.expiresAt) > nowMs)
      .map((r) => ({ id: r.id, needId: r.needId, method: r.method, heldUntil: r.expiresAt }));
    return sendJson(response, 200, { network: 'testnet', account, gifts: out, pending, labels: LABELS });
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
      return sendJson(response, 201, { network: 'testnet', xaman: { signUrl: created.signUrl, qrUrl: created.qrUrl, websocketUrl: created.websocketUrl } });
    } catch {
      return sendJson(response, 503, { error: 'xaman_unavailable' });
    }
  }

  async function handleConditions(request, response) {
    // The stage 5 release condition pool is retired: conditions are made on the donor's
    // device. History stays readable for the release key holders; nothing new is accepted.
    if (request.method === 'POST') return sendJson(response, 410, { error: 'release_condition_pool_retired' });
    if (request.method !== 'GET') return methodNotAllowed(response, 'GET');
    const principal = authenticate(request);
    if (!principal) return sendJson(response, 401, { error: 'unauthorized' });
    if (!principal.scopes.includes('custody:conditions')) return sendJson(response, 403, { error: 'forbidden' });
    return sendJson(response, 200, { network: 'testnet', pool: await donorStore.conditionPoolStatus() });
  }

  /**
   * A gift's sealed release kit, for the oracles. Public on purpose: the envelope opens only
   * with the sealing key, and each key share only with its own oracle's private key.
   */
  async function handleReleaseKit(response, condition) {
    const kit = await donorStore.getReleaseKit(condition.toUpperCase());
    if (!kit) return sendJson(response, 404, { error: 'release_kit_not_found' });
    return sendJson(response, 200, {
      network: 'testnet',
      version: 1,
      made_on: 'donor_device',
      gift: {
        id: kit.giftId, needId: kit.needId, status: kit.status, escrowId: kit.escrowId, createTxHash: kit.createTxHash,
        destination: kit.destination, destinationTag: kit.destinationTag, amountDrops: kit.amountDrops, createdAt: kit.createdAt,
      },
      condition: kit.condition,
      sealedEnvelope: kit.sealedEnvelope,
      oracleShares: kit.oracleShares,
      note: 'Sealed on the donor\'s device. The envelope opens only when both oracles open their own key share with their own private key. VeriChar cannot open it.',
    });
  }

  return async function handleDonor(request, response, url) {
    const path = url.pathname;
    try {
      if (path === '/v1/custody/conditions') return await handleConditions(request, response), true;
      const kitMatch = ROUTES.releaseKit.exec(path);
      if (kitMatch) {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handleReleaseKit(response, kitMatch[1]), true;
      }
      if (path === '/v1/donor/needs') {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handleNeeds(response), true;
      }
      if (path === '/v1/donor/gifts') {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handleMyGifts(response, url.searchParams.get('account')), true;
      }
      for (const [re, handler] of [[ROUTES.start, handleStart], [ROUTES.finish, handleFinish], [ROUTES.refundXaman, handleRefundXaman]]) {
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
